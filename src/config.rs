use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

use anyhow::{Result, bail};
use log::LevelFilter;
use serde::Deserialize;

const DEFAULT_CONFIG_PATH: &str = "config/config.toml";
const DEFAULT_RULES_PATH: &str = "config/rules.txt";
/// tls_rf 分片数的安全上限,防止误配置导致巨量内存分配
const MAX_RECORD_SEGMENTS: usize = 256;

static CONFIG: OnceLock<Config> = OnceLock::new();
static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
static DOMAIN_MATCHER: OnceLock<DomainMatcher> = OnceLock::new();

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// HTTP CONNECT 代理监听地址；为 None 时不启动 HTTP 代理
    pub http_listen: Option<String>,
    /// 透明代理监听端口；为 None 时不启动透明代理。
    /// 内部固定绑定到 IPv6 通配地址 `[::]:port`,以单 socket 双栈同时接收 IPv4 与 IPv6 流量。
    pub tproxy_port: Option<u16>,
    /// 日志等级 (off/error/warn/info/debug/trace),省略时使用 info
    pub log_level: LevelFilter,
    /// 上游连接使用的 SO_MARK,需与 nft 规则里的 AGENT_MARK 一致;0 表示不设置
    pub fwmark: u32,
    /// 同时处理的最大连接数,超过后新连接会等待(背压),避免无限制 spawn 耗尽资源
    pub max_connections: usize,
    /// tls-rf 参数,对所有命中规则的连接统一生效
    pub tls_rf: TlsRfConfig,
    /// 纯文本规则文件路径,每行一条规则
    pub rules_file: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            http_listen: None,
            tproxy_port: None,
            log_level: LevelFilter::Info,
            fwmark: 0,
            max_connections: 1024,
            tls_rf: TlsRfConfig::default(),
            rules_file: DEFAULT_RULES_PATH.to_string(),
        }
    }
}

/// tls-rf(TLS 记录分片)参数。
/// records 与 segments 同时为 1 时等同于直接转发 ClientHello。
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct TlsRfConfig {
    /// 把 ClientHello 拆成几条 TLS record(1 表示保持单条 record)
    pub records: usize,
    /// 把最终数据拆成几个 TCP 分段发送(1 表示一次性写出)
    pub segments: usize,
    /// 分段之间的等待毫秒数,0 表示不等待
    pub interval_ms: u64,
    /// 记录层版本 0x0301 改为 0x0304(第 3 字节改成 0x04)
    pub mod_minor_ver: bool,
    /// 第一条 record 在握手头内部断开,使握手长度字段成为下一条 record 的开头
    pub header_split: bool,
    /// 第一条 record 用 0x0303,其余用 0x0301(优先于 mod_minor_ver)
    pub alt_record_ver: bool,
    /// TCP 紧急数据,当前未实现
    pub oob: bool,
    /// 前 20 字节走两次 OOB,当前未实现
    pub oobex: bool,
}

impl Default for TlsRfConfig {
    fn default() -> Self {
        Self {
            records: 4,
            segments: 1,
            interval_ms: 50,
            mod_minor_ver: true,
            header_split: false,
            alt_record_ver: false,
            oob: false,
            oobex: false,
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    /// 普通域名匹配自身及其所有子域名;`*.example.com` 只匹配其子域名
    pub domains: Vec<String>,
    /// 上游IP地址，如果为空则使用系统DNS获取到的IP
    pub ip: Option<String>,
}

/// 打印错误并直接退出进程。
fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    std::process::exit(1)
}

/// 读取文件内容;读取失败会打印原因并直接退出进程。
fn load_file(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| fail(format!("read {path} failed: {e}")))
}

/// 解析纯文本规则:一行一条,空行与 `#` 开头的行忽略。
/// 每行格式为 `domain,domain|ip`,其中 `|ip` 可省略。
fn parse_rules(text: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (domain_part, ip) = match line.split_once('|') {
            Some((domain_part, ip)) => {
                let ip = ip.trim();
                if ip.is_empty() {
                    bail!("第 {line_no} 行: '|' 后缺少 IP");
                }
                if ip.parse::<std::net::IpAddr>().is_err() {
                    bail!("第 {line_no} 行: 无效的 IP `{ip}`");
                }
                (domain_part, Some(ip.to_string()))
            }
            None => (line, None),
        };

        let domains: Vec<String> = domain_part
            .split(',')
            .map(str::trim)
            .filter(|domain| !domain.is_empty())
            .map(str::to_string)
            .collect();
        if domains.is_empty() {
            bail!("第 {line_no} 行: 缺少域名");
        }

        rules.push(Rule { domains, ip });
    }
    Ok(rules)
}

pub fn get_config() -> &'static Config {
    CONFIG.get_or_init(|| {
        let text = load_file(DEFAULT_CONFIG_PATH);
        let cfg: Config = toml::from_str(&text)
            .unwrap_or_else(|e| fail(format!("parse {DEFAULT_CONFIG_PATH} failed: {e}")));
        cfg.validate();
        cfg
    })
}

impl Config {
    /// 参数校验:非法或未实现的配置直接退出进程,避免静默失效。
    fn validate(&self) {
        if self.http_listen.is_none() && self.tproxy_port.is_none() {
            fail("[配置错误]: http_listen 和 tproxy_port 至少配置一个");
        }
        if self.max_connections == 0 {
            fail("[配置错误]: max_connections 必须 >= 1");
        }
        if self.tls_rf.oob || self.tls_rf.oobex {
            fail("[配置错误]: tls_rf.oob / tls_rf.oobex(MSG_OOB)暂未实现,请保持 false");
        }
        if self.tls_rf.records == 0 || self.tls_rf.records > MAX_RECORD_SEGMENTS {
            fail(format!(
                "[配置错误]: tls_rf.records 必须在 1..={MAX_RECORD_SEGMENTS} 之间"
            ));
        }
        if self.tls_rf.segments == 0 || self.tls_rf.segments > MAX_RECORD_SEGMENTS {
            fail(format!(
                "[配置错误]: tls_rf.segments 必须在 1..={MAX_RECORD_SEGMENTS} 之间"
            ));
        }
    }
}

/// 规则表,首次访问时从 rules_file 解析并缓存。
pub fn get_rules() -> &'static [Rule] {
    RULES.get_or_init(|| {
        let path = &get_config().rules_file;
        let text = load_file(path);
        let rules =
            parse_rules(&text).unwrap_or_else(|e| fail(format!("parse {path} failed: {e:#}")));
        if rules.is_empty() {
            fail(format!("[配置错误]: {path} 中没有任何规则,请至少配置一条"));
        }
        rules
    })
}

pub fn render_smartdns_config(rules: &[Rule]) -> String {
    let mut out = String::new();
    for rule in rules {
        for domain in &rule.domains {
            let domain = normalize_domain(domain);
            match &rule.ip {
                Some(ip) => out.push_str(&format!("address /{domain}/{ip}\n")),
                None => out.push_str(&format!("domain-rules /{domain}/ -n trusted\n")),
            }
        }
    }
    out
}

/// 同一后缀可能同时存在普通域名和 `*.` 规则;普通域名更具体,优先命中。
#[derive(Default)]
struct SuffixRule {
    exact: Option<usize>,
    wildcard: Option<usize>,
}

struct DomainMatcher {
    rule_by_suffix: HashMap<String, SuffixRule>,
}

impl DomainMatcher {
    fn new(rules: &[Rule]) -> Self {
        let mut rule_by_suffix: HashMap<String, SuffixRule> = HashMap::new();
        for (index, rule) in rules.iter().enumerate() {
            for domain in &rule.domains {
                let domain = normalize_domain(domain);
                let (key, wildcard) = match domain.strip_prefix("*.") {
                    Some(parent) => (parent, true),
                    None => (&*domain, false),
                };
                if key.is_empty() {
                    continue;
                }
                let entry = rule_by_suffix.entry(key.to_string()).or_default();
                let slot = if wildcard {
                    &mut entry.wildcard
                } else {
                    &mut entry.exact
                };
                if slot.is_some() {
                    log::warn!("规则域名重复: {domain}");
                    continue;
                }
                *slot = Some(index);
            }
        }
        Self { rule_by_suffix }
    }

    /// 从最具体的后缀逐级向上查找,先命中的规则优先:
    /// 普通域名匹配自身及所有子域名,`*.` 规则只匹配子域名。
    fn lookup(&self, host: &str) -> Option<usize> {
        let host = normalize_domain(host);
        if host.is_empty() {
            return None;
        }

        let mut candidate: &str = &host;
        let mut is_host = true;
        loop {
            if let Some(entry) = self.rule_by_suffix.get(candidate) {
                if let Some(index) = entry.exact {
                    return Some(index);
                }
                if !is_host
                    && let Some(index) = entry.wildcard
                {
                    return Some(index);
                }
            }
            let (_, parent) = candidate.split_once('.')?;
            candidate = parent;
            is_host = false;
        }
    }
}

fn normalize_domain(domain: &str) -> Cow<'_, str> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

/// 查找命中的规则:按最具体的后缀优先,普通域名匹配自身及所有子域名,
/// `*.` 前缀只匹配子域名。
pub fn lookup(host: &str) -> Option<&'static Rule> {
    let rules = get_rules();
    let matcher = DOMAIN_MATCHER.get_or_init(|| DomainMatcher::new(rules));
    let index = matcher.lookup(host)?;
    Some(&rules[index])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(domains: &[&str]) -> Rule {
        Rule {
            domains: domains.iter().map(|domain| domain.to_string()).collect(),
            ip: None,
        }
    }

    #[test]
    fn plain_domain_matches_itself_and_subdomains() {
        let rules = vec![rule(&["Example.COM."])];
        let matcher = DomainMatcher::new(&rules);

        assert_eq!(matcher.lookup("example.com"), Some(0));
        assert_eq!(matcher.lookup("EXAMPLE.COM."), Some(0));
        assert_eq!(matcher.lookup("api.example.com"), Some(0));
        assert_eq!(matcher.lookup("a.b.example.com"), Some(0));
        assert_eq!(matcher.lookup("notexample.com"), None);
        assert_eq!(matcher.lookup("example.com.evil"), None);
        assert_eq!(matcher.lookup(""), None);
    }

    #[test]
    fn wildcard_matches_subdomains_but_not_apex() {
        let rules = vec![rule(&["*.Example.COM."]), rule(&["example.net"])];
        let matcher = DomainMatcher::new(&rules);

        assert_eq!(matcher.lookup("api.example.com"), Some(0));
        assert_eq!(matcher.lookup("a.b.example.com"), Some(0));
        assert_eq!(matcher.lookup("example.com"), None);
        assert_eq!(matcher.lookup("example.net"), Some(1));
        assert_eq!(matcher.lookup("api.example.net"), Some(1));
        assert_eq!(matcher.lookup("xxxx.com"), None);
        assert_eq!(matcher.lookup("example.com.evil"), None);
    }

    #[test]
    fn prefers_more_specific_rule() {
        let rules = vec![rule(&["abc.com"]), rule(&["a.abc.com"]), rule(&["*.abc.com"])];
        let matcher = DomainMatcher::new(&rules);

        assert_eq!(matcher.lookup("abc.com"), Some(0));
        assert_eq!(matcher.lookup("b.abc.com"), Some(0));
        assert_eq!(matcher.lookup("x.b.abc.com"), Some(0));
        // a.abc.com 有独立配置,优先使用
        assert_eq!(matcher.lookup("a.abc.com"), Some(1));
        assert_eq!(matcher.lookup("x.a.abc.com"), Some(1));
    }

    #[test]
    fn prefers_exact_over_wildcard_and_specific_wildcards() {
        let rules = vec![
            rule(&["*.example.com"]),
            rule(&["*.EXAMPLE.COM"]),
            rule(&["*.api.example.com"]),
            rule(&["v1.api.example.com"]),
        ];
        let matcher = DomainMatcher::new(&rules);

        assert_eq!(matcher.lookup("www.example.com"), Some(0));
        assert_eq!(matcher.lookup("api.example.com"), Some(0));
        assert_eq!(matcher.lookup("v2.api.example.com"), Some(2));
        assert_eq!(matcher.lookup("v1.api.example.com"), Some(3));
    }

    #[test]
    fn parses_plain_text_rules() {
        let text = "\
# 注释行
github.com, gist.github.com |20.27.177.113

jsdelivr.net,cdn.jsdelivr.net
   # 缩进注释
pixiv.net|1.2.3.4
";
        let rules = parse_rules(text).unwrap();

        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].domains, ["github.com", "gist.github.com"]);
        assert_eq!(rules[0].ip.as_deref(), Some("20.27.177.113"));
        assert_eq!(rules[1].domains, ["jsdelivr.net", "cdn.jsdelivr.net"]);
        assert_eq!(rules[1].ip, None);
        assert_eq!(rules[2].domains, ["pixiv.net"]);
        assert_eq!(rules[2].ip.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn rejects_malformed_plain_text_rules() {
        assert!(parse_rules("github.com|").is_err());
        assert!(parse_rules("github.com|not-an-ip").is_err());
        assert!(parse_rules(",,").is_err());
        assert!(parse_rules("").unwrap().is_empty());
    }

    #[test]
    fn renders_dns_config() {
        let rules = vec![
            Rule {
                domains: vec!["github.com".into(), "gist.github.com".into()],
                ip: Some("20.27.177.113".into()),
            },
            rule(&["jsdelivr.net", "*.Example.COM."]),
        ];

        assert_eq!(
            render_smartdns_config(&rules),
            "\
address /github.com/20.27.177.113
address /gist.github.com/20.27.177.113
domain-rules /jsdelivr.net/ -n trusted
domain-rules /*.example.com/ -n trusted
"
        );
    }

    /// 查看最终的配置
    #[test]
    fn print_pretty_config() {
        let cfg = get_config();
        println!("{:#?}", cfg);
    }

    /// 查看最终的规则
    #[test]
    fn print_pretty_rules() {
        let rules = get_rules();
        println!("{rules:#?}");
    }
}
