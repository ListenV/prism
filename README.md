## 项目介绍

一个本地代理程序。

## 使用说明

**本程序须配合SmartDNS来使用**，依赖SmartDNS来获取真实域名IP。

### 配置文件

- 默认配置文件：`config/config.toml.example`，重命名为`config.toml` 后生效
- 规则文件：`config/rules.txt`

### SmartDNS 配置

1. 将SmartDNS配置为系统DNS
2. SmartDNS 可信DNS服务器分组名称必须为 `trusted`
3. 使用命令 `prism --convert-to-smartdns-config config/sni-blocking.list` 根据规则文件生成 SmartDNS 配置文件
4. 在 SmartDNS 配置文件中引用生成的配置 `conf-file sni-blocking.list`

### 启动程序即可

```
./prism
```
