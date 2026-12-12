# Shadowrocket Top 500 直连补充规则

从 [Tranco 日榜](https://tranco-list.eu/) 前 500 名筛选域名，结合 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 的同一版本分类表，生成 [direct.list](https://raw.githubusercontent.com/jerryam/sr-top500-direct/main/public/direct.list)。这只是规则集，不是完整配置，也不是节点订阅。

## 接入

将下面一行放在 Shadowrocket 本地配置的 `[Rule]` 段，排在广告拦截、AI 和其他指定策略之后、通用地区规则及 `FINAL` 之前。如果原来已有同一份静态白名单，请替换它，而不是重复添加。

```ini
RULE-SET,https://raw.githubusercontent.com/jerryam/sr-top500-direct/main/public/direct.list,DIRECT
```

首次使用请确认规则已下载。域名排名反映流行度，不代表本地网络一定能直连。

## 规则和更新

- 跳过 `.cn`、`covered.txt` 内的域名及其子域，以及命中 `gfw.txt` 或 `reject-list.txt` 的候选域名。
- `legacy.txt` 中保留的兼容例外只有在仍然入榜且通过上述检查时才生效。这些例外不因 `proxy-list.txt` 分类单独撤销。其他域名须命中 `direct-list.txt` 且不命中 `proxy-list.txt`。
- [更新任务](https://github.com/jerryam/sr-top500-direct/actions/workflows/update.yml) 计划每天北京时间 09:23 运行，也可手动触发。通过测试和数据校验后，仅当规则内容变化时提交 `public/direct.list`。上游下载或检查失败时保留上一版。
- 客户端拉取和仓库生成是两个独立步骤。可在工作流中将 `TOP_N` 设为 `500`、`1000` 或 `5000`，无需修改规则集地址。
