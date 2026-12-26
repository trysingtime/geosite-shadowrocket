# geosite-shadowrocket

Daily automated Shadowrocket `.list` conversions from [`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat) (`sing` branch).

## Properties

- **19 focused single-service & private rulesets** (`rules/*.list`) matching `MetaCubeX/meta-rules-dat` geosite/geoip definitions.
- **Shadowrocket-native syntax**: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `IP-CIDR6` only (no QuantumultX `HOST-*` directives).
- **Zero accidental local DNS triggers**: every `IP-CIDR` / `IP-CIDR6` rule carries `,no-resolve`.
- **Automated validation gate**: [`scripts/sync.py`](scripts/sync.py) verifies minimum rule counts, syntax invariants, and golden entries before overwriting files.

## Included Rulesets

`amazon`, `apple`, `bilibili`, `category-games`, `disney`, `github`, `google`, `hbo`, `meta`, `microsoft`, `netflix`, `paypal`, `private`, `spotify`, `steam-cn`, `telegram`, `tiktok`, `twitter`, `youtube`

## Usage

Reference via Shadowrocket `RULE-SET`:

```ini
RULE-SET,https://raw.githubusercontent.com/trysingtime/geosite-shadowrocket/main/rules/google.list,PROXY
```
