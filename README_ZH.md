> **Notice / 公告:** This repository, including CloudRec and CloudRec Lite, is scheduled to be archived on **January 4, 2027 (UTC+8)**. Please see the [archive notice and community discussion](https://github.com/antgroup/CloudRec/issues/128) for details and submit feedback by **January 3, 2027, 23:59 (UTC+8)**.
>
> 本仓库（包括 CloudRec 和 CloudRec Lite）计划于 **2027 年 1 月 4 日（北京时间）** 归档。详情及后续安排见[归档公示与社区讨论](https://github.com/antgroup/CloudRec/issues/128)，欢迎于 **2027 年 1 月 3 日 23:59（北京时间）前**反馈。

<div align="center">
  <h1>CloudRec ☁️🛡️</h1>
  <p>
    <img src="https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square">
    <a href="https://www.cloudrec.cloud/docs/intro"><img src="https://img.shields.io/badge/doc-English-blue?style=flat-square"></a>
    <a href="https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx"><img src="https://img.shields.io/badge/文档-简体中文-blue?style=flat-square"></a>
    <a href="https://qr.dingtalk.com/action/joingroup?code=v1,k1,rsTf3mOAcQuKrY0//YlclWTUG4zcL9eQGsJIjjDj88A=&_dt_no_comment=1&origin=11"><img src="https://img.shields.io/badge/DingTalk-Join_CloudRec-brightgreen?logo=data:image/svg+xml;base64,PHN2ZyB0PSIxNzQ3NzIxMzEzNDg4IiBjbGFzcz0iaWNvbiIgdmlld0JveD0iMCAwIDEwMjQgMTAyNCIgdmVyc2lvbj0iMS4xIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHAtaWQ9IjcxMzgiIHdpZHRoPSIyMDAiIGhlaWdodD0iMjAwIj48cGF0aCBkPSJNOTA4LjQ3NCAzODEuOTJjLTEuNzY3IDcuNDctNi4xMjggMTguNDE5LTEyLjI0NiAzMS42MjRoMC4xMzJsLTAuNyAxLjIyM2MtMzUuNjk1IDc2LjQ5Mi0xMjguODk0IDIyNi41MTItMTI4Ljg5NCAyMjYuNTEycy0wLjExOS0wLjM1NC0wLjQ4Ni0wLjkzOGwtMjcuMjM1IDQ3LjQ4NWgxMzEuMjU0TDYxOS42MSAxMDIxLjcwNWw1Ni45MDMtMjI3LjEyOUg1NzMuMjM2bDM1Ljg4Ni0xNTAuMTljLTI5LjAzMyA3LjAxMS02My4zNSAxNi42NTQtMTAzLjk5MyAyOS43NCAwIDAtNTQuOTgyIDMyLjI0OS0xNTguMzgyLTYyLjAzNyAwIDAtNjkuNzM2LTYxLjUzMy0yOS4zMDQtNzYuOTA5IDE3LjE5Ni02LjUzOCA4My40OS0xNC44MzIgMTM1LjY0NS0yMS44OTQgNzAuNDg3LTkuNTQzIDExMy44NDgtMTQuNTk2IDExMy44NDgtMTQuNTk2cy0yMTcuMzE2IDMuMjU1LTI2OC44Ny00Ljg2NmMtNTEuNTU3LTguMTItMTE2Ljk1OS05NC4yNzUtMTMwLjg5LTE3MC4wMTkgMCAwLTIxLjU0Ny00MS41OCA0Ni4zMzQtMjEuODk0czM0OC44NTUgNzYuNjMyIDM0OC44NTUgNzYuNjMyLTM2NS40MjMtMTEyLjIwNC0zODkuNzQtMTM5LjU3OGMtMjQuMzEyLTI3LjM3NC03MS41NTctMTQ5LjQyMy02NS40MS0yMjQuNDIgMCAwIDIuNjY1LTE4LjY5OCAyMS44MDQtMTMuNjg3IDAgMCAyNzAuMTQ5IDEyMy42NCA0NTQuODc1IDE5MS4zMjMgMTg0LjcyNCA2Ny42ODMgMzQ1LjMzIDEwMi4xMDggMzI0LjU4IDE4OS43Mzl6IiBmaWxsPSIjMzI5NkZBIiBwLWlkPSI3MTM5Ij48L3BhdGg+PC9zdmc+Cg==&style=flat-square" /></a>
    <a href="https://demo.cloudrec.cloud"><img src="https://img.shields.io/badge/Demo-Try_CloudRec-orange?style=flat-square&logo=data:image/svg+xml;base64,PHN2ZyB0PSIxNzQ3NzIxNjg1MDQxIiBjbGFzcz0iaWNvbiIgdmlld0JveD0iMCAwIDEwMjQgMTAyNCIgdmVyc2lvbj0iMS4xIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHAtaWQ9IjkxMzAiIHdpZHRoPSIyMDAiIGhlaWdodD0iMjAwIj48cGF0aCBkPSJNMjkwLjA5OTIgNDA5LjZIMTU1LjEzNmEzNzEuNDA0OCAzNzEuNDA0OCAwIDAgMC0xNC4yODQ4IDEwMi40YzAgMzUuNTMyOCA0Ljk2NjQgNjkuODg4IDE0LjMzNiAxMDIuNGgxMzQuOTYzMmMtNS42MzItMzIuNzY4LTguNDk5Mi02Ni45MTg0LTguNDk5Mi0xMDIuNCAwLTM1LjQ4MTYgMi44NjcyLTY5LjYzMiA4LjQ5OTItMTAyLjR6IG01Mi4wNzA0IDBhNTQyLjEwNTYgNTQyLjEwNTYgMCAwIDAtOS4zNjk2IDEwMi40YzAgMzUuNzM3NiAzLjA3MiA2OS44ODggOS4zNjk2IDEwMi40SDQ4Ni40VjQwOS42SDM0Mi4xNjk2eiBtNzUuMDA4IDQ2MS4zNjMyQTQ5MS44Nzg0IDQ5MS44Nzg0IDAgMCAxIDMwMS41NjggNjY1LjZIMTczLjk3NzZhMzcyLjA3MDQgMzcyLjA3MDQgMCAwIDAgMjQzLjIgMjA1LjM2MzJ6IG02OS4yMjI0LTMuNTg0VjY2NS42SDM1NC45Njk2YzI0LjA2NCA3Ny4xMDcyIDY3Ljg0IDE0NC4yMzA0IDEzMS40MzA0IDIwMS44MzA0ek00MTcuMTc3NiAxNTMuMDg4QTM3Mi4wNzA0IDM3Mi4wNzA0IDAgMCAwIDE3My45Nzc2IDM1OC40SDMwMS41NjhhNDkxLjg3ODQgNDkxLjg3ODQgMCAwIDEgMTE1LjU1ODQtMjA1LjM2MzJ6IG02OS4yMjI0IDMuNTg0QzQyMi44MDk2IDIxNC4xMTg0IDM3OS4wODQ4IDI4MS4yNDE2IDM1NC45Njk2IDM1OC40SDQ4Ni40VjE1Ni41Njk2ek03MzMuOTAwOCA0MDkuNmM1LjYzMiAzMi43NjggOC40OTkyIDY2LjkxODQgOC40OTkyIDEwMi40IDAgMzUuNDgxNi0yLjg2NzIgNjkuNjMyLTguNDk5MiAxMDIuNGgxMzUuMDE0NGM5LjMxODQtMzIuNTEyIDE0LjI4NDgtNjYuODY3MiAxNC4yODQ4LTEwMi40cy00Ljk2NjQtNjkuODg4LTE0LjMzNi0xMDIuNGgtMTM0Ljk2MzJ6IG0tNTIuMDcwNCAwSDUzNy42djIwNC44aDE0NC4yMzA0YzYuMjQ2NC0zMi41MTIgOS4zNjk2LTY2LjY2MjQgOS4zNjk2LTEwMi40cy0zLjA3Mi02OS44ODgtOS4zNjk2LTEwMi40eiBtLTc1LjAwOCA0NjEuMzYzMkEzNzIuMDcwNCAzNzIuMDcwNCAwIDAgMCA4NTAuMDIyNCA2NjUuNkg3MjIuNDMyYTQ5MS44Nzg0IDQ5MS44Nzg0IDAgMCAxLTExNS41NTg0IDIwNS4zNjMyeiBtLTY5LjIyMjQtMy41ODRjNjMuNTkwNC01Ny41NDg4IDEwNy4zMTUyLTEyNC42NzIgMTMxLjQzMDQtMjAxLjc3OTJINTM3LjZ2MjAxLjgzMDR6TTYwNi44MjI0IDE1My4wODhBNDkxLjg3ODQgNDkxLjg3ODQgMCAwIDEgNzIyLjQzMiAzNTguNGgxMjcuNjQxNmEzNzIuMDcwNCAzNzIuMDcwNCAwIDAgMC0yNDMuMi0yMDUuMzYzMnogbS02OS4yMjI0IDMuNTg0VjM1OC40aDEzMS40MzA0Yy0yNC4wNjQtNzcuMTA3Mi02Ny44NC0xNDQuMjMwNC0xMzEuNDMwNC0yMDEuODMwNHpNNTEyIDk0Ny4yYTQzNS4yIDQzNS4yIDAgMSAxIDAtODcwLjQgNDM1LjIgNDM1LjIgMCAwIDEgMCA4NzAuNHoiIGZpbGw9IiM1MmE4ZjkiIHAtaWQ9IjkxMzEiPjwvcGF0aD48L3N2Zz4K" /></a>
  </p>
</div>

CloudRec 是一款开源的多云安全态势管理（CSPM）平台，旨在帮助组织提升云环境的安全性。CloudRec提供了开放可扩展的云资产采集框架和基于OPA的规则管理引擎，您可以基于CloudRec轻松实现企业云环境的全面资产采集、实时安全巡检、风险事件运营。

## CloudRec Lite

CloudRec Lite 是 CloudRec 的全新轻量版本，用一个 CLI 完成轻量 CSPM 的
完整流程。它默认本地优先，面向希望快速发现云上风险、但不想先运维一套
服务端平台的中小团队：采集云资产、执行策略巡检、查看风险链路、导出结
果、打开本地 Web 控制台，都可以在几分钟内完成。

<div align="center">
  <a href="doc/videos/cloudrec-lite-promo.mp4" aria-label="观看 CloudRec Lite 演示视频">
    <img src="doc/images/cloudrec-lite-promo-preview.gif" alt="CloudRec Lite 产品动图预览" width="720">
  </a>
  <br>
  <sub>动图预览。点击图片可查看完整 MP4 演示。</sub>
</div>

CloudRec Lite 适合作为完整 CSPM 平台前的更快起点：

- **一个 CLI 完成所有功能**：凭证、资产发现、风险巡检、资产/风险查询、
  导出、规则质量检查、本地 Web 查看都由同一个命令行完成。
- **无需服务端堆栈**：扫描结果保存在本地，需要排查时打开内嵌只读控制台。
- **带资产上下文的风险**：把风险关联回受影响资源、地域、账号和拓扑路径，
  不只展示孤立规则命中。
- **规则质量优先**：基于 OPA 策略，并提供规则覆盖、证据、修复建议的发布前
  校验门禁。
- **开源友好的演进路径**：先用 Lite 快速启动，后续需要多用户运营、Collector
  和企业流程时，再切换到完整 CloudRec 部署。

CloudRec Lite 尤其适合阿里云快速体检、本地演示、CI 风格规则校验，以及
小团队安全复盘。完整 Lite 使用说明见 [lite/README.md](lite/README.md)，
维护者发布 checklist 见 [RELEASE.md](RELEASE.md)。

---

# 关键特性

+ [🔗丰富的巡检规则](https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx/woi2erlkl5s4k4a1)：除内置的高危规则外，提供了基于OPA的灵活规则配置引擎，且支持多个资产关联分析
+ [🔗混合云支持](https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx/wx0er2045iwivp03)：内置支持阿里云、AWS、华为云、腾讯云等多种云服务提供商，并可按需扩展专有云；并提供了Collector采集框架，可按需拓展支持其他云厂商
+ 支持在页面中管理资产、编辑规则、处置风险，并按租户组织成员和云账号。

## 🌟 核心能力矩阵

| 功能模块     | 特性描述                                                     |
| ------------ | ------------------------------------------------------------ |
| **资产发现** | 覆盖主流公有云平台，自动发现30+云服务/200+资源类型，提供框架级支持，可轻松的按需拓展 |
| **风险检测** | 基于企业级的实战规则，覆盖网络防护、身份安全、安全防护、数据保护、日志审计等多种场景 |
| **策略引擎** | 基于OPA的声明式策略管理，可动态调整规则无硬编码，无需重新部署 |
| **修复闭环** | 集成企业微信/钉钉，告警策略可灵活配置                        |


---

# 🚀 快速开始

+ **CloudRec Lite**：本地单二进制、无需服务端，适合快速发现阿里云风险。见 [lite/README.md](lite/README.md)。
+ **完整 CloudRec**：服务端、Collector、多用户和企业化运营能力。继续使用下面的部署文档。

### 完整 CloudRec 服务端

CloudRec 的租户仅用于功能管理，方便同一组织按团队管理成员和云账号。同一实例内没有严格的租户安全隔离机制。

建议企业自行部署 CloudRec，按业务需要管理用户和集成的权限。需要严格隔离的客户或业务部门应分别部署独立实例。详见[服务端租户说明](SECURITY.md#tenant-isolation-in-the-cloudrec-server)。

升级现有服务端前，请先阅读[认证升级说明](docs/server-auth-upgrade.md)。

使用仓库提供的 Compose 启动内置 Collector 时，由平台管理员为该实例签发注册凭据。
Compose 将设备身份保存在 `collector-state` 卷中。重建容器后保留该卷，使用原注册凭据重新启动采集器。

+ [docker compose 部署](https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx/nx2syhgl3boeivqe)
+ [普通部署](https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx/mq6ofobgh3tle32c)
+ [本地开发](https://cloudrec.yuque.com/org-wiki-cloudrec-iew3sz/hocvhx/ztshd0t0wuabshmc)

# 🏗 系统架构

![arch](doc/images/arch.jpg)

# 📚 核心概念

## 📡 Collector 采集器

```yaml
# Collector name, if not configured, hostname will be used
AgentName: "Alibaba CloudHuawei Cloud,AWS,Tencent Cloud,GCP,Baidu Cloud Collector"
# The server URL, http://localhost:8080 is used by default, and can be adjusted according to actual conditions
ServerUrl: "http://localhost:8080"

# eg：@every 30s、@every 5m、@every 1h
# @every 5m means obtaining an account every five minutes. If the current task is finished, skip this task.
Cron: "@every 5m"

# If RunOnlyOnce is set to false, the program will be executed once immediately, but the program will not exit. It will be run regularly according to the Cron cycle.
# If RunOnlyOnce is set to true, the program will be executed once immediately and then exit.
RunOnlyOnce: false

# Access token, which is used to authenticate the request. You can get it from the server
AccessToken: "change your access token"

#  Deployment site. If the deployment site is configured as 'S1', only cloudAccount of this site can be obtained. If the deployment site is not configured, all cloudAccount can be obtained.
#  eg:["S1"]
#  eg:["S1","I2","TE"]
Sites: [  ]

# Pay attention to the risk error information. If the error message contains text, the risk will be submitted to the server
AttentionErrorTexts: [ "NoPermission", "NotAuthorized", "NotApplicable",
                       "Forbidden.RAM", "Forbidden", "Throttling.User", "Throttling", "InvalidAccessKeyId.NotFound", "ServiceUnavailable", "Forbidden" ]
```



## 📜 Rego 策略示例

```javascript
package ecs_security_groups_misconfig
import rego.v1

default risk := false
risk if {
  has_public_address
  count(security_groups_misconfig) != 0
}

public_ip_address := input.Instance.PublicIpAddress.IpAddress
has_public_address if {
  count(public_ip_address) > 0
}

security_groups_misconfig contains sg_rule if {
  sg_rule := input.SecurityGroups[_].Permissions[_]
  parts := split(sg_rule.SourceCidrIp, "/")
  size := to_number(parts[1])
  size <= 8
  sg_rule.Direction == "ingress"
  sg_rule.Policy == "Accept"
}
```

# 🤝 参与贡献

## 开发流程

1. Fork 主仓库
2. 创建特性分支 (git checkout -b feat/awesome-feature)
3. 提交代码 (git commit -am 'Add awesome feature')
4. 推送分支 (git push origin feat/awesome-feature)
5. 创建 Pull Request

# **<font style="color:rgb(38, 38, 38);">📬</font>** 联系我们

![](https://cdn.nlark.com/yuque/0/2025/png/22047253/1747635633316-59227dad-e9a2-4971-b29d-eb7b5b5c1953.png)

# 📜 开源协议

本项目采用 Apache-2.0 许可证，完整文本请见 LICENSE 文件。商业使用需遵守补充条款。
