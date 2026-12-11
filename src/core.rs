use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::config;

const MAX_HEADER_SIZE: usize = 64 * 1024;
const SNIFF_TIMEOUT: Duration = Duration::from_millis(500);

// TLS 记录层常量,取值与 enimul tunnel.go 保持一致
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_MAJOR_VERSION: u8 = 0x03;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_RECORD_LEN: usize = (1 << 14) + 2048;
const TLS_EXT_SNI: u16 = 0x0000;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_EXT_ECH: u16 = 0x00fe;
const TLS_EXT_ESNI: u16 = 0xffce;

pub async fn run_http_conn(mut client: TcpStream) -> Result<()> {
    let Some(request) = read_connect(&mut client).await? else {
        return Ok(());
    };
    let ConnectRequest {
        host,
        port,
        leftover,
    } = request;

    let rule = config::lookup(&host);
    let target = rule.and_then(|rule| rule.ip.as_deref()).unwrap_or(&host);
    let Some(upstream) = open_tunnel(&mut client, &host, target, port).await? else {
        return Ok(());
    };

    match rule {
        Some(_) => {
            log::debug!("规则命中 {host}:{port},上游 {target}");
            run_inspected(client, upstream, leftover, &host, target, port).await
        }
        None => {
            log::debug!("tunnel: {target}:{port}");
            relay_tcp(client, upstream, &leftover).await
        }
    }
}

/// 创建透明代理监听 socket。TPROXY 要求在 bind 前设置 IP_TRANSPARENT。
/// 配置 IPv6 通配地址时以单 socket 双栈(V6ONLY=0)同时接收 IPv4 与 IPv6 流量。
pub fn tproxy_listener(addr: &str) -> Result<TcpListener> {
    let addr: SocketAddr = addr.parse().context("invalid tproxy address")?;
    let ipv4 = addr.is_ipv4();
    let socket = Socket::new(
        if ipv4 { Domain::IPV4 } else { Domain::IPV6 },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    if !ipv4 {
        // 关闭 V6ONLY,让单个 IPv6 socket 同时接收 IPv4/IPv6 流量
        socket.set_only_v6(false)?;
    }
    #[cfg(target_os = "linux")]
    set_tproxy_opts(&socket, ipv4)?;
    socket.bind(&socket2::SockAddr::from(addr))?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

#[cfg(target_os = "linux")]
fn set_tproxy_opts(socket: &Socket, ipv4: bool) -> Result<()> {
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    let on: libc::c_int = 1;
    // 透明代理必需:允许绑定/接收非本机地址
    set_sockopt(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, &on)?;
    if !ipv4 {
        set_sockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, &on)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_sockopt(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    value: &libc::c_int,
) -> Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (value as *const libc::c_int).cast(),
            std::mem::size_of_val(value) as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error()).context("setsockopt 失败");
    }
    Ok(())
}

/// 单 socket 双栈(V6ONLY=0)下,IPv4 连接在 getsockname 里会以
/// IPv4-mapped 形式(::ffff:a.b.c.d)返回,这里归一化为纯 IPv4,
/// 与 Go net 包对 LocalAddr 的处理一致。
fn normalize_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        _ => addr,
    }
}

/// 透明代理入口:原始目的地址由 TPROXY 设置到 socket 本地地址,用 getsockname 读取。
pub async fn run_tproxy_conn(mut client: TcpStream) -> Result<()> {
    let original = client
        .local_addr()
        .map(normalize_mapped)
        .context("get original destination failed")?;
    let port = original.port();
    let target = original.ip().to_string();
    log::debug!("tproxy: 原始目的 {original}");

    let Sniffed { domain, prefetched } = sniff_initial(&mut client, port).await;
    let rule = domain.as_deref().and_then(config::lookup);
    let upstream_target = rule
        .and_then(|rule| rule.ip.as_deref())
        .unwrap_or(&target)
        .to_string();

    let upstream = match connect_upstream(&upstream_target, port).await {
        Ok(upstream) => upstream,
        Err(error) => {
            let domain = domain.as_deref().unwrap_or("-");
            if is_connection_reset(&error) {
                log::warn!("tproxy: [{domain}] {upstream_target}:{port} 此域名可能被阻断");
            } else {
                log::warn!("tproxy: [{domain}] {upstream_target}:{port} 上游连接失败: {error}");
            }
            return Ok(());
        }
    };

    match (rule, domain) {
        (Some(_), Some(domain)) => {
            log::debug!("tproxy: 规则命中 {domain}:{port},上游 {upstream_target}");
            run_inspected(
                client,
                upstream,
                prefetched,
                &domain,
                &upstream_target,
                port,
            )
            .await
        }
        _ => {
            log::debug!("tproxy: {target}:{port} 未命中规则,原样中继");
            relay_tcp(client, upstream, &prefetched).await
        }
    }
}

struct Sniffed {
    domain: Option<String>,
    prefetched: Vec<u8>,
}

/// 透明模式首包嗅探:最多等 500ms 拿域名,超时后保留已读字节按原样转发。
async fn sniff_initial(client: &mut TcpStream, port: u16) -> Sniffed {
    let mut prefetched = Vec::new();
    let domain = match port {
        443 => sniff_tls(client, &mut prefetched).await,
        80 => sniff_http(client, &mut prefetched).await,
        _ => None,
    };
    Sniffed { domain, prefetched }
}

async fn sniff_tls(client: &mut TcpStream, prefetched: &mut Vec<u8>) -> Option<String> {
    match tokio::time::timeout(SNIFF_TIMEOUT, read_client_hello_into(client, prefetched)).await {
        Ok(Ok(Some(hello))) => match parse_client_hello(&hello.payload) {
            Ok(info) if info.ech => {
                log::debug!("tproxy: 检测到 ECH/ESNI,不按 SNI 匹配");
                None
            }
            Ok(info) => info.sni_abs().and_then(|(off, len)| {
                hello
                    .record
                    .get(off..off + len)
                    .map(|name| String::from_utf8_lossy(name).to_string())
            }),
            Err(error) => {
                log::debug!("tproxy: ClientHello 解析失败: {error:#}");
                None
            }
        },
        Ok(Ok(None)) => None,
        Ok(Err(error)) => {
            log::debug!("tproxy: 读取 ClientHello 失败: {error:#}");
            None
        }
        Err(_) => {
            log::debug!("tproxy: 500ms 内未读到完整 ClientHello,按原样转发");
            None
        }
    }
}

async fn sniff_http(client: &mut TcpStream, prefetched: &mut Vec<u8>) -> Option<String> {
    match tokio::time::timeout(SNIFF_TIMEOUT, read_http_head(client, prefetched)).await {
        Ok(Ok(host)) => host,
        Ok(Err(error)) => {
            log::debug!("tproxy: 读取 HTTP 请求头失败: {error:#}");
            None
        }
        Err(_) => {
            log::debug!("tproxy: 500ms 内未读到 HTTP 请求头,按原样转发");
            None
        }
    }
}

struct ConnectRequest {
    host: String,
    port: u16,
    leftover: Vec<u8>,
}

/// 读取并校验 CONNECT 请求,保留请求头之后已经读到的字节。
async fn read_connect(client: &mut TcpStream) -> Result<Option<ConnectRequest>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > MAX_HEADER_SIZE {
            bail!("request header too large");
        }
    };

    let header = std::str::from_utf8(&buf[..header_end])?;
    let first = header.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let authority = match (parts.next(), parts.next(), parts.next()) {
        (Some(method), Some(authority), Some(_version))
            if method.eq_ignore_ascii_case("CONNECT") =>
        {
            authority
        }
        _ => {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(None);
        }
    };
    let (host, port) = split_host_port(authority);
    let leftover = buf.split_off(header_end);
    Ok(Some(ConnectRequest {
        host,
        port,
        leftover,
    }))
}

fn split_host_port(authority: &str) -> (String, u16) {
    // IPv6 字面量 [::1] 或 [::1]:port,主机部分需去掉方括号
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        return (host.to_string(), port);
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && let Ok(port) = port.parse()
    {
        return (host.to_string(), port);
    }
    (authority.to_string(), 443)
}

/// 建立上游连接。配置了 fwmark 时给 socket 设置 SO_MARK,
/// 让 nft 的 output 规则能识别并放行代理自身流量,否则会被再次劫持形成回环。
async fn connect_upstream(target: &str, port: u16) -> io::Result<TcpStream> {
    #[cfg(target_os = "linux")]
    {
        // SO_MARK 只用于让 nft 放行透明代理自身流量;纯 HTTP 代理没有这个回环问题,
        // 且设置 SO_MARK 需要 CAP_NET_ADMIN,普通用户会直接 EPERM。
        let cfg = config::get_config();
        if cfg.tproxy_port.is_some() && cfg.fwmark != 0 {
            return connect_marked(target, port, cfg.fwmark).await;
        }
    }
    TcpStream::connect((target, port)).await
}

#[cfg(target_os = "linux")]
async fn connect_marked(target: &str, port: u16, mark: u32) -> io::Result<TcpStream> {
    use std::os::fd::AsRawFd;
    use tokio::net::TcpSocket;

    let addr = tokio::net::lookup_host((target, port))
        .await?
        .next()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no usable address")
        })?;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of_val(&mark) as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.connect(addr).await
}

/// 统一建立上游连接,成功后再向客户端确认隧道。
async fn open_tunnel(
    client: &mut TcpStream,
    domain: &str,
    target: &str,
    port: u16,
) -> Result<Option<TcpStream>> {
    let upstream = match connect_upstream(target, port).await {
        Ok(stream) => stream,
        Err(error) => {
            reject_upstream(client, domain, target, port, error).await;
            return Ok(None);
        }
    };
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(Some(upstream))
}

/// DNS 解析失败判定:
/// Windows: WSAHOST_NOT_FOUND(11001) / WSATRY_AGAIN(11002) / WSANO_RECOVERY(11003) / WSANO_DATA(11004)
/// Unix:    EAI_NONAME(-2) / EAI_AGAIN(-3) / EAI_FAIL(-4) / EAI_NODATA(-5)
///
/// 但 Rust std 的 getaddrinfo 失败在 Unix 上不写 raw_os_error(实测为 None,
/// 也没有可区分的稳定 ErrorKind),因此还需按错误消息识别;
/// 解析结果为空时 std 报 `could not resolve to any addresses`,
/// 本文件的 connect_marked 报 `no usable address`,也归为 DNS 失败。
fn is_dns_failure(e: &io::Error) -> bool {
    if matches!(
        e.raw_os_error(),
        Some(11001 | 11002 | 11003 | 11004 | -2 | -3 | -4 | -5)
    ) {
        return true;
    }
    let msg = e.to_string();
    msg.contains("failed to lookup address information")
        || msg.contains("could not resolve to any addresses")
        || (e.kind() == io::ErrorKind::AddrNotAvailable && msg.contains("no usable address"))
}

/// 连接被对端重置(Connection reset)判定。
/// 使用稳定的 `ErrorKind::ConnectionReset`,在 Windows / Linux / macOS 上均会归一化到该变体,
/// 无需依赖 raw_os_error 或平台相关的错误消息。
fn is_connection_reset(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionReset
}

/// 上游不可用:回 502 并关闭连接。DNS 屏蔽属于预期行为,只记 debug,避免日志噪音。
async fn reject_upstream(
    client: &mut TcpStream,
    domain: &str,
    target: &str,
    port: u16,
    error: io::Error,
) {
    let reason = if is_dns_failure(&error) {
        log::debug!("domain={domain} ip={target} port={port} 无 DNS 记录(可能被广告屏蔽规则拦截),已返回 502");
        "DNS resolution failed (host blocked or nonexistent)"
    } else if is_connection_reset(&error) {
        log::warn!("domain={domain} ip={target} port={port} 此域名可能被阻断");
        "connection reset (domain possibly blocked)"
    } else {
        log::warn!("domain={domain} ip={target} port={port} 上游连接失败: {error}");
        "upstream connect failed"
    };
    let resp = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        reason.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
}

// ---------- TCP 数据转发 ----------

async fn relay_tcp(mut client: TcpStream, mut upstream: TcpStream, leftover: &[u8]) -> Result<()> {
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }
    // copy_bidirectional 在任一侧读到 EOF 时会主动 shutdown 另一侧写端,避免半关闭挂起
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// CONNECT 之后先嗅探首包:只有完整可解析的 ClientHello 才做 tls-rf,
/// 其余情况(明文 HTTP、其他协议、ECH/ESNI、记录层异常)一律原样中继。
///
/// QUIC(HTTP/3)基于 UDP,不会进入这个 TCP 监听器;浏览器走 HTTP 代理时
/// 会自动回退到 TCP 上的 TLS,所以这里不需要为 QUIC 做额外放行。
async fn run_inspected(
    client: TcpStream,
    mut upstream: TcpStream,
    leftover: Vec<u8>,
    host: &str,
    target: &str,
    port: u16,
) -> Result<()> {
    let mut client = PrefixedStream::new(leftover, client);

    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    if client.read_exact(&mut header).await.is_err() {
        log::debug!("{target}:{port} 空隧道,客户端未发送数据");
        return Ok(());
    }

    if header[0] != TLS_RECORD_HANDSHAKE || header[1] != TLS_MAJOR_VERSION {
        let proto = if looks_like_http(&header) {
            "HTTP 明文"
        } else {
            "非 TLS"
        };
        log::debug!("{target}:{port} {proto}流量,原样中继");
        return relay_with_prefix(client, upstream, &header).await;
    }

    let hello = match read_client_hello(&mut client, header).await {
        Ok(HelloRead::Complete(hello)) => hello,
        Ok(HelloRead::Passthrough(raw)) => {
            log::debug!("{target}:{port} 记录层不是 handshake,原样中继");
            return relay_with_prefix(client, upstream, &raw).await;
        }
        Err(e) => {
            log::debug!("{target}:{port} 读取 ClientHello 失败: {e:#}");
            return Ok(());
        }
    };

    let info = match parse_client_hello(&hello.payload) {
        Ok(info) => info,
        Err(e) => {
            log::debug!("{target}:{port} ClientHello 解析失败({e:#}),原样转发");
            return relay_with_prefix(client, upstream, &hello.raw).await;
        }
    };

    let sni = info.sni_abs();
    let sni_text = match sni {
        Some((off, len)) => String::from_utf8_lossy(&hello.record[off..off + len]).to_string(),
        None => "-".to_string(),
    };

    // ECH/ESNI:SNI 已被加密,拆分只会破坏握手,按 enimul 的做法直接透传
    if info.ech {
        log::info!("tls-rf: {target}:{port} 检测到 ECH/ESNI,原样转发 sni={sni_text}");
        return relay_with_prefix(client, upstream, &hello.raw).await;
    }
    // 没有 SNI:挑不出分片点,退化为直连转发
    let Some(sni) = sni else {
        log::info!("tls-rf: {target}:{port} 未找到 SNI,原样转发");
        return relay_with_prefix(client, upstream, &hello.raw).await;
    };
    if !host.eq_ignore_ascii_case(&sni_text) {
        log::debug!("tls-rf: {target}:{port} SNI 与 CONNECT 主机不一致: {sni_text}");
    }

    let cfg = &config::get_config().tls_rf;
    log::info!(
        "[{sni_text}] port={port} tls13={}",
        info.tls13
    );

    send_records(&mut upstream, &hello.record, Some(sni), cfg)
        .await
        .context("send fragmented ClientHello")?;

    let (rest, client) = client.into_parts();
    relay_tcp(client, upstream, &rest).await
}

/// 把已消费的字节补回上游后继续双向中继
async fn relay_with_prefix(
    client: PrefixedStream<TcpStream>,
    mut upstream: TcpStream,
    prefix: &[u8],
) -> Result<()> {
    if !prefix.is_empty() {
        upstream.write_all(prefix).await?;
    }
    let (rest, client) = client.into_parts();
    relay_tcp(client, upstream, &rest).await
}

/// 仅用于日志:首 5 字节是否像 HTTP 请求行
fn looks_like_http(head: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN",
    ];
    METHODS.contains(&head)
}

enum HelloRead {
    /// 拿到了完整的 ClientHello
    Complete(ClientHello),
    /// 记录层不符合预期,把已读到的原始字节原样转发
    Passthrough(Vec<u8>),
}

struct ClientHello {
    /// 客户端发来的原始字节(可能含多条 record),透传时使用
    raw: Vec<u8>,
    /// 合并后的单条 ClientHello record,分片时使用
    record: Vec<u8>,
    /// 合并后的握手消息(含握手头,不含 record 头)
    payload: Vec<u8>,
}

/// 读取一次数据并追加到 `raw`。返回 false 表示对端已关闭。
/// 每次 `read` 完成后再写入 `raw`,因此被 timeout 取消时已读字节不会丢失。
async fn read_more<R>(client: &mut R, raw: &mut Vec<u8>) -> Result<bool>
where
    R: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 4096];
    let n = client.read(&mut tmp).await?;
    if n == 0 {
        return Ok(false);
    }
    raw.extend_from_slice(&tmp[..n]);
    Ok(true)
}

/// 读取完整 ClientHello,并把所有消费的字节追加到 `raw`。
/// 返回 None 表示不是 TLS 或连接提前结束。
async fn read_client_hello_into<R>(client: &mut R, raw: &mut Vec<u8>) -> Result<Option<ClientHello>>
where
    R: AsyncRead + Unpin,
{
    while raw.len() < TLS_RECORD_HEADER_LEN {
        if !read_more(client, raw).await? {
            return Ok(None);
        }
    }
    match read_client_hello_core(client, raw).await? {
        ClientHelloCore::Complete(hello) => Ok(Some(hello)),
        ClientHelloCore::NotTls | ClientHelloCore::Eof => Ok(None),
    }
}

/// `read_client_hello_core` 的读取结果
enum ClientHelloCore {
    /// 成功读取并合并了完整 ClientHello
    Complete(ClientHello),
    /// 首 record 不是 TLS handshake,或 record 长度非法
    NotTls,
    /// 连接在 ClientHello 完整前提前结束(EOF)
    Eof,
}

/// 从 `raw` 已含的首 record 头开始,循环读取并合并 record,直到握手消息完整。
/// 读取到的所有字节都追加到 `raw`(可能含 ClientHello 之后的额外字节)。
async fn read_client_hello_core<R>(
    client: &mut R,
    raw: &mut Vec<u8>,
) -> Result<ClientHelloCore>
where
    R: AsyncRead + Unpin,
{
    let mut record_start = 0usize;
    let mut payload = Vec::new();

    loop {
        let header: [u8; TLS_RECORD_HEADER_LEN] =
            raw[record_start..record_start + TLS_RECORD_HEADER_LEN]
                .try_into()
                .unwrap();
        if header[0] != TLS_RECORD_HANDSHAKE || header[1] != TLS_MAJOR_VERSION {
            return Ok(ClientHelloCore::NotTls);
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > TLS_MAX_RECORD_LEN {
            return Ok(ClientHelloCore::NotTls);
        }
        let body_start = record_start + TLS_RECORD_HEADER_LEN;
        let record_end = body_start + len;
        while raw.len() < record_end {
            if !read_more(client, raw).await? {
                return Ok(ClientHelloCore::Eof);
            }
        }
        payload.extend_from_slice(&raw[body_start..record_end]);
        record_start = record_end;

        if payload.len() >= 4 {
            let hs_len =
                ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
            if payload.len() >= 4 + hs_len {
                break;
            }
        }
        if payload.len() > u16::MAX as usize {
            bail!("ClientHello 超过 {} 字节", u16::MAX);
        }

        while raw.len() < record_start + TLS_RECORD_HEADER_LEN {
            if !read_more(client, raw).await? {
                return Ok(ClientHelloCore::Eof);
            }
        }
    }

    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len());
    record.extend_from_slice(&raw[..3]);
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(&payload);

    Ok(ClientHelloCore::Complete(ClientHello {
        raw: raw[..record_start].to_vec(),
        record,
        payload,
    }))
}

/// 读取 HTTP 请求头到 `\r\n\r\n`,返回 Host 头中的主机名。
async fn read_http_head<R>(client: &mut R, raw: &mut Vec<u8>) -> Result<Option<String>>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(end) = find_header_end(raw) {
            return Ok(parse_http_host(&raw[..end]));
        }
        if raw.len() > MAX_HEADER_SIZE {
            bail!("request header too large");
        }
        if !read_more(client, raw).await? {
            return Ok(None);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_http_host(head: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request = lines.next()?;
    if request.is_empty() {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        let host = value.trim();
        let host = match host.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
            _ => host,
        };
        return (!host.is_empty()).then(|| host.to_string());
    }
    None
}

/// 逐条读取 TLS record,直到握手消息完整;记录层异常时返回 Passthrough
async fn read_client_hello<R>(
    client: &mut R,
    first: [u8; TLS_RECORD_HEADER_LEN],
) -> Result<HelloRead>
where
    R: AsyncRead + Unpin,
{
    let mut raw = Vec::with_capacity(512);
    raw.extend_from_slice(&first);
    match read_client_hello_core(client, &mut raw).await? {
        ClientHelloCore::Complete(hello) => Ok(HelloRead::Complete(hello)),
        ClientHelloCore::NotTls => Ok(HelloRead::Passthrough(raw)),
        ClientHelloCore::Eof => bail!("读取 ClientHello 时连接提前关闭"),
    }
}

struct HelloInfo {
    /// SNI 在握手消息体内的 (偏移, 长度)
    sni: Option<(usize, usize)>,
    /// supported_versions 扩展出现即认为客户端支持 TLS 1.3
    tls13: bool,
    /// ECH(0xfe) 或 ESNI(0xffce) 扩展
    ech: bool,
}

impl HelloInfo {
    /// SNI 在合并 record 内的绝对偏移 = record 头 5 + 握手头 4
    fn sni_abs(&self) -> Option<(usize, usize)> {
        self.sni
            .map(|(off, len)| (off + TLS_RECORD_HEADER_LEN + 4, len))
    }
}

/// 完整解析 ClientHello:校验 SNI 偏移,并识别 TLS 1.3 与 ECH/ESNI。
/// 扩展或字段越界一律返回错误,由调用方退化为原样转发。
fn parse_client_hello(payload: &[u8]) -> Result<HelloInfo> {
    if payload.len() < 4 {
        bail!("握手消息过短");
    }
    if payload[0] != 0x01 {
        bail!("不是 ClientHello(handshake type={})", payload[0]);
    }
    let hs_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if hs_len + 4 > payload.len() {
        bail!("握手长度超过 record 长度");
    }
    let body = &payload[4..4 + hs_len];
    if body.len() < 2 + 32 + 1 {
        bail!("ClientHello 缺少必要字段");
    }

    let mut c = Cursor::new(body);
    c.skip(2 + 32, "client_version/random")?;
    let session_id_len = c.u8("session_id_len")? as usize;
    c.skip(session_id_len, "session_id")?;
    let cipher_suites_len = c.u16("cipher_suites_len")? as usize;
    c.skip(cipher_suites_len, "cipher_suites")?;
    let compression_len = c.u8("compression_methods_len")? as usize;
    c.skip(compression_len, "compression_methods")?;

    // 没有扩展:合法,但没有 SNI
    if c.remaining() < 2 {
        return Ok(HelloInfo {
            sni: None,
            tls13: false,
            ech: false,
        });
    }
    let extensions_len = c.u16("extensions_len")? as usize;
    let extensions_end = c.pos + extensions_len;
    if extensions_end > body.len() {
        bail!("扩展长度超过握手消息");
    }

    let mut info = HelloInfo {
        sni: None,
        tls13: false,
        ech: false,
    };
    while c.pos + 4 <= extensions_end {
        let ty = c.u16("extension_type")?;
        let len = c.u16("extension_len")? as usize;
        let start = c.pos;
        let end = start + len;
        if end > extensions_end {
            bail!("扩展 0x{ty:04x} 长度越界");
        }
        match ty {
            TLS_EXT_SUPPORTED_VERSIONS => info.tls13 = true,
            TLS_EXT_ECH | TLS_EXT_ESNI => info.ech = true,
            TLS_EXT_SNI => {
                if info.sni.is_some() {
                    bail!("重复的 SNI 扩展");
                }
                // server_name_list: list_len(2) + name_type(1) + name_len(2) + name
                let data = &body[start..end];
                if data.len() < 5 {
                    bail!("SNI 扩展过短");
                }
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                if list_len + 2 != len {
                    bail!("SNI 列表长度不匹配");
                }
                if data[2] != 0 {
                    bail!("不支持的 SNI 名称类型 {}", data[2]);
                }
                let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                if name_len == 0 || data.len() < 5 + name_len {
                    bail!("SNI 名称长度越界");
                }
                info.sni = Some((start + 5, name_len));
            }
            _ => {}
        }
        c.pos = end;
    }
    Ok(info)
}

/// 分片点:取 SNI 中最后一个 '.' 的位置(与 enimul findLastDotOrMidPos 一致),
/// 让 '.' 成为下一段开头,DPI 无法把两段拼成完整域名
fn find_cut(record: &[u8], sni: Option<(usize, usize)>) -> usize {
    let Some((off, len)) = sni else {
        return record.len() / 2;
    };
    let Some(host) = record.get(off..(off + len).min(record.len())) else {
        return record.len() / 2;
    };
    let cut = match host.iter().rposition(|&b| b == b'.') {
        Some(i) => off + i,
        None => off + host.len() / 2,
    };
    cut.clamp(1, record.len())
}

/// 把 data 均分成 n 份追加到 out;prefix 非空时每份都包一层 record 头
fn split_into(data: &[u8], prefix: Option<&[u8]>, n: usize, out: &mut Vec<Vec<u8>>) {
    if data.is_empty() || n == 0 {
        return;
    }
    let base = data.len() / n;
    if base == 0 {
        out.push(make_record(prefix, data));
        return;
    }
    let mut start = 0;
    for i in 0..n {
        let end = if i + 1 == n { data.len() } else { start + base };
        out.push(make_record(prefix, &data[start..end]));
        start = end;
    }
}

fn make_record(prefix: Option<&[u8]>, payload: &[u8]) -> Vec<u8> {
    match prefix {
        None => payload.to_vec(),
        Some(p) => {
            let mut v = Vec::with_capacity(p.len() + 2 + payload.len());
            v.extend_from_slice(p);
            v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            v.extend_from_slice(payload);
            v
        }
    }
}

/// 参考 Go 版 SendRecords:records 控制 TLS 记录数,segments 控制 TCP 分段数,
/// 两者都为 1 时原样转发。oob / oobex 未实现,由配置校验拦截。
async fn send_records<W>(
    w: &mut W,
    hello: &[u8],
    sni: Option<(usize, usize)>,
    cfg: &config::TlsRfConfig,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if hello.len() < 10 {
        bail!("ClientHello too short ({} bytes)", hello.len());
    }
    // 快速路径:单条 record 且单段、无需改版本时,直接原样写出,避免克隆整个 ClientHello
    if cfg.records <= 1 && cfg.segments <= 1 && !cfg.mod_minor_ver {
        w.write_all(hello).await?;
        return Ok(());
    }

    let mut hello = hello.to_vec();
    if cfg.mod_minor_ver {
        hello[2] = 0x04;
    }
    let interval = Duration::from_millis(cfg.interval_ms);
    let cut = find_cut(&hello, sni);

    // 单条 record:只在 TCP 层切分
    if cfg.records <= 1 {
        if cfg.segments <= 1 {
            w.write_all(&hello).await?;
            return Ok(());
        }
        let mut pieces = Vec::with_capacity(cfg.segments);
        let left = cfg.segments / 2;
        split_into(&hello[..cut], None, left.max(1), &mut pieces);
        split_into(&hello[cut..], None, cfg.segments - left, &mut pieces);
        write_pieces(w, &pieces, interval).await?;
        return Ok(());
    }

    // 多条 record:每块都带 record 头,总数等于 records
    let header = hello[..3].to_vec();
    let cut = cut.clamp(5, hello.len());
    let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(cfg.records);
    if cfg.header_split && cut > 8 {
        // 第一条 record 停在握手头内部,把最后 1 个握手长度字节留给下一条 record
        chunks.push(make_record(Some(&header), &hello[5..8]));
        let remaining = cfg.records - 1;
        if remaining == 1 {
            chunks.push(make_record(Some(&header), &hello[8..]));
        } else {
            let rest_left = (remaining / 2).max(1);
            let rest_right = remaining - rest_left;
            split_into(&hello[8..cut], Some(&header), rest_left, &mut chunks);
            split_into(&hello[cut..], Some(&header), rest_right, &mut chunks);
        }
    } else {
        let left = cfg.records / 2;
        split_into(&hello[5..cut], Some(&header), left.max(1), &mut chunks);
        split_into(
            &hello[cut..],
            Some(&header),
            cfg.records - left,
            &mut chunks,
        );
    }

    if cfg.alt_record_ver && chunks.len() >= 2 {
        // 首条 record 用 0x0303,其余用 0x0301,覆写 mod_minor_ver 的统一版本
        for (i, c) in chunks.iter_mut().enumerate() {
            c[1] = 0x03;
            c[2] = if i == 0 { 0x03 } else { 0x01 };
        }
    }

    let merged: Vec<u8> = chunks.concat();
    if cfg.segments <= 1 || merged.len() <= cfg.segments {
        w.write_all(&merged).await?;
        return Ok(());
    }
    let base = merged.len() / cfg.segments;
    let mut pieces = Vec::with_capacity(cfg.segments);
    for i in 0..cfg.segments {
        let start = i * base;
        let end = if i + 1 == cfg.segments {
            merged.len()
        } else {
            start + base
        };
        pieces.push(merged[start..end].to_vec());
    }
    write_pieces(w, &pieces, interval).await
}

/// 逐段写出,相邻两段之间按需等待
async fn write_pieces<W>(w: &mut W, pieces: &[Vec<u8>], interval: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let last = pieces.iter().rposition(|p| !p.is_empty());
    for (i, p) in pieces.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        w.write_all(p).await?;
        if !interval.is_zero() && Some(i) != last {
            tokio::time::sleep(interval).await;
        }
    }
    Ok(())
}

/// 把 CONNECT 请求头之后已读取的字节重新放到客户端流前面。
struct PrefixedStream<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> PrefixedStream<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// 取出尚未消费的前缀字节与内层流。
    fn into_parts(self) -> (Vec<u8>, T) {
        let rest = self.prefix[self.pos..].to_vec();
        (rest, self.inner)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.pos < me.prefix.len() {
            let n = (me.prefix.len() - me.pos).min(buf.remaining());
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            if me.pos == me.prefix.len() {
                me.prefix.clear();
                me.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

/// 解析 ClientHello 用的只读游标
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize, name: &str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("ClientHello 字段 {name} 长度溢出"))?;
        let out = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| anyhow::anyhow!("ClientHello 字段 {name} 越界"))?;
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self, name: &str) -> Result<u8> {
        Ok(self.take(1, name)?[0])
    }
    fn u16(&mut self, name: &str) -> Result<u16> {
        let bytes = self.take(2, name)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn skip(&mut self, n: usize, name: &str) -> Result<()> {
        self.take(n, name).map(|_| ())
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TlsRfConfig;

    fn push_ext(ext: &mut Vec<u8>, ty: u16, data: &[u8]) {
        ext.extend_from_slice(&ty.to_be_bytes());
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(data);
    }

    /// 构造一条只含 SNI 与若干额外扩展的 ClientHello record
    fn client_hello(host: &str, extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut ext = Vec::new();
        push_ext(&mut ext, TLS_EXT_SNI, &sni);
        for (ty, data) in extra {
            push_ext(&mut ext, *ty, data);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![TLS_RECORD_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn payload(record: &[u8]) -> &[u8] {
        &record[TLS_RECORD_HEADER_LEN..]
    }

    #[test]
    fn parses_http_host_header() {
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nhost: EXAMPLE.com\r\n\r\n").as_deref(),
            Some("EXAMPLE.com")
        );
        assert_eq!(parse_http_host(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn splits_host_port_including_ipv6() {
        assert_eq!(split_host_port("example.com"), ("example.com".to_string(), 443));
        assert_eq!(
            split_host_port("example.com:8080"),
            ("example.com".to_string(), 8080)
        );
        assert_eq!(split_host_port("[::1]:8080"), ("::1".to_string(), 8080));
        assert_eq!(split_host_port("[::1]"), ("::1".to_string(), 443));
    }

    #[test]
    fn detects_dns_failure_variants() {
        // Windows WSA 错误码
        assert!(is_dns_failure(&io::Error::from_raw_os_error(11001)));
        // Unix getaddrinfo 失败:raw_os_error 为 None,只能靠错误消息识别
        assert!(is_dns_failure(&io::Error::other(
            "failed to lookup address information: Name or service not known",
        )));
        // 解析结果为空
        assert!(is_dns_failure(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any addresses",
        )));
        assert!(is_dns_failure(&io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no usable address",
        )));
        // 真实连接错误不应被当成 DNS 失败
        assert!(!is_dns_failure(&io::Error::from_raw_os_error(111)));
        assert!(!is_dns_failure(&io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Connection refused",
        )));
    }

    #[test]
    fn detects_connection_reset() {
        assert!(is_connection_reset(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_connection_reset(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(!is_connection_reset(&io::Error::from(
            io::ErrorKind::ConnectionAborted
        )));
    }

    #[tokio::test]
    async fn read_client_hello_into_keeps_extra_bytes() {
        let record = client_hello("www.example.com", &[]);
        let mut input = record.clone();
        input.extend_from_slice(b"EXTRA");

        let mut rest: &[u8] = &input;
        let mut raw = Vec::new();
        let hello = read_client_hello_into(&mut rest, &mut raw)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(raw, input);
        assert_eq!(hello.raw, record);
        assert_eq!(hello.payload, record[5..]);
    }

    #[test]
    fn sni_offsets_point_at_host_name() {
        let record = client_hello("www.example.com", &[]);
        let info = parse_client_hello(payload(&record)).unwrap();
        let (off, len) = info.sni_abs().unwrap();

        assert_eq!(&record[off..off + len], b"www.example.com");
        assert!(!info.tls13);
        assert!(!info.ech);
    }

    #[test]
    fn detects_ech_esni_and_tls13() {
        for ext in [TLS_EXT_ECH, TLS_EXT_ESNI] {
            let record = client_hello("a.example.com", &[(ext, vec![0x01])]);
            assert!(parse_client_hello(payload(&record)).unwrap().ech);
        }

        let record = client_hello(
            "a.example.com",
            &[(TLS_EXT_SUPPORTED_VERSIONS, vec![0x02, 0x03, 0x04])],
        );
        let info = parse_client_hello(payload(&record)).unwrap();
        assert!(info.tls13);
        assert!(!info.ech);
    }

    #[test]
    fn rejects_malformed_extension_length() {
        let mut record = client_hello("a.example.com", &[]);
        // SNI 扩展长度字段置于 54..56(record 5 + 握手头 4 + 前置字段 45)
        record[54] = 0xFF;
        record[55] = 0xFF;

        assert!(parse_client_hello(payload(&record)).is_err());
    }

    #[tokio::test]
    async fn read_client_hello_merges_multiple_records() {
        let record = client_hello("www.example.com", &[]);
        let split = 20;
        let mut input = Vec::new();
        for part in [&record[5..5 + split], &record[5 + split..]] {
            input.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01]);
            input.extend_from_slice(&(part.len() as u16).to_be_bytes());
            input.extend_from_slice(part);
        }

        let first: [u8; TLS_RECORD_HEADER_LEN] = input[..5].try_into().unwrap();
        let mut rest = &input[5..];
        let hello = match read_client_hello(&mut rest, first).await.unwrap() {
            HelloRead::Complete(hello) => hello,
            HelloRead::Passthrough(_) => panic!("应当合并成功"),
        };

        assert_eq!(hello.raw, input);
        assert_eq!(hello.payload, record[5..]);
        assert_eq!(hello.record[0], TLS_RECORD_HANDSHAKE);
    }

    #[tokio::test]
    async fn read_client_hello_falls_back_on_non_handshake_record() {
        let record = client_hello("www.example.com", &[]);
        let mut input = Vec::new();
        let part = &record[5..15];
        input.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01]);
        input.extend_from_slice(&(part.len() as u16).to_be_bytes());
        input.extend_from_slice(part);
        // 握手未结束,下一条却是 application data
        input.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x00]);

        let first: [u8; TLS_RECORD_HEADER_LEN] = input[..5].try_into().unwrap();
        let mut rest = &input[5..];
        match read_client_hello(&mut rest, first).await.unwrap() {
            HelloRead::Passthrough(raw) => assert_eq!(raw, input),
            HelloRead::Complete(_) => panic!("记录层异常时应回退为透传"),
        }
    }

    #[test]
    fn find_cut_lands_before_last_dot() {
        let record = client_hello("a.b.example.com", &[]);
        let info = parse_client_hello(payload(&record)).unwrap();
        let cut = find_cut(&record, info.sni_abs());

        assert_eq!(record[cut], b'.');
        assert_eq!(&record[cut + 1..cut + 4], b"com");
    }

    #[tokio::test]
    async fn tls_rf_reassembles_to_original_handshake() {
        let record = client_hello("www.example.com", &[]);
        let info = parse_client_hello(payload(&record)).unwrap();
        let cfg = TlsRfConfig {
            records: 3,
            segments: 1,
            interval_ms: 0,
            mod_minor_ver: true,
            ..TlsRfConfig::default()
        };

        let mut out = Vec::new();
        send_records(&mut out, &record, info.sni_abs(), &cfg)
            .await
            .unwrap();

        let mut pos = 0;
        let mut count = 0;
        let mut reassembled = Vec::new();
        while pos + TLS_RECORD_HEADER_LEN <= out.len() {
            assert_eq!(out[pos], TLS_RECORD_HANDSHAKE);
            let len = u16::from_be_bytes([out[pos + 3], out[pos + 4]]) as usize;
            reassembled.extend_from_slice(&out[pos + TLS_RECORD_HEADER_LEN..pos + 5 + len]);
            pos += TLS_RECORD_HEADER_LEN + len;
            count += 1;
        }

        assert_eq!(pos, out.len());
        assert_eq!(count, 3);
        assert_eq!(reassembled.as_slice(), payload(&record));
        assert_eq!(out[2], 0x04); // mod_minor_ver 生效
    }

    #[tokio::test]
    async fn tls_rf_single_record_with_segments_keeps_bytes() {
        let record = client_hello("www.example.com", &[]);
        let info = parse_client_hello(payload(&record)).unwrap();
        let cfg = TlsRfConfig {
            records: 1,
            segments: 4,
            interval_ms: 0,
            mod_minor_ver: false,
            ..TlsRfConfig::default()
        };

        let mut out = Vec::new();
        send_records(&mut out, &record, info.sni_abs(), &cfg)
            .await
            .unwrap();

        assert_eq!(out, record);
    }

    #[tokio::test]
    async fn tls_rf_header_split_keeps_handshake_header_bytes() {
        let record = client_hello("www.example.com", &[]);
        let info = parse_client_hello(payload(&record)).unwrap();
        let cfg = TlsRfConfig {
            records: 2,
            header_split: true,
            interval_ms: 0,
            mod_minor_ver: false,
            ..TlsRfConfig::default()
        };

        let mut out = Vec::new();
        send_records(&mut out, &record, info.sni_abs(), &cfg)
            .await
            .unwrap();

        let first_len = u16::from_be_bytes([out[3], out[4]]) as usize;
        assert_eq!(first_len, 3);
        assert_eq!(&out[5..8], &record[5..8]);
    }
}
