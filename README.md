# Threat Investigation

> **v1.0.3 — Readability Update**  
> Security Intelligence Platform の **Investigate / Relate** レイヤー。

Threat Investigation は、MITRE ATT&CK® Enterprise を基盤に、Threat Actor / Software / Technique / Platform を起点として、ATT&CK に記録された Evidence と Relationship を短時間で確認するための静的 Web ツールです。

Security Intelligence Library の **Observe / Interpret** と、Vulnerability Intelligence の **Prioritize** の間をつなぎます。

```text
Security Intelligence Library
        Observe / Interpret
                ↓
        Threat Investigation
         Investigate / Relate
                ↓
     Vulnerability Intelligence
            Prioritize
                ↓
               Act
```

## v1.0 の設計原則

1. **Search-first** — 種別が分からなくても name / alias / ATT&CK ID から検索開始できます。
2. **Entity Resolution と Investigation を分離** — 曖昧な検索語を勝手に調査対象へ確定しません。
3. **Finding first** — STEP 3 は Finding を主役にし、Context / Evidence / Further Investigation は必要なときだけ参照します。
4. **Evidence boundary を明示** — Direct Match、ATT&CK Relationship、Environment Overlay、Dashboard-derived view を混同しません。
5. **No risk score** — ATT&CK の関係件数や Dashboard 独自 Lens を危険度・攻撃可能性・対策優先度として扱いません。
6. **Environment is optional** — My Environment 未登録でも調査できます。Environment Overlay は任意です。

## v1.0 の対象

- Threat Actor: ATT&CK Group (`intrusion-set`)
- Software: ATT&CK Malware / Tool
- Technique: ATT&CK Technique / Sub-technique
- Platform: ATT&CK Platform metadata を起点に関連 Entity を調べる Investigation target
- Campaign: Profile / Explorer での関連調査対象

Platform は独立した STIX Entity ではないため、Technique / Software / Actor と同じ意味での Profile は作りません。

## 主な機能

- Search scope: `All / Threat Actor / Software / Technology`
- ATT&CK ID / name / alias / prefix / contains による Entity Resolution
- 同順位候補が複数ある場合の明示的な Target 選択
- General を既定とする Investigation Context
- Identity / Internet-facing / Virtualization / Server / Cloud Lens
- 任意の Environment Overlay
- Sticky Launch Bar による Target / Lens / Overlay の確認
- Finding → Context → Evidence → Further Investigation の読解フロー
- Threat Actor / Software / Technique / Campaign Profile
- Platform 起点の Investigation Result
- Entity 間の ATT&CK direct relationship drill-down
- 長い Related Entity リストの `+N more / Show less` 展開
- Shared Environment Profile (`peridotan-security-environment-v1`)
- Security Intelligence Library からの Navigation Context 受け取り
- Vulnerability Intelligence への Context-preserving navigation
- Browser-readable MIT License / Legal & Data Notice
- 文字サイズ `標準 / 大 / 特大` の切替とブラウザ内設定保存

## Evidence semantics

### Direct Match
ATT&CK ID / name / alias の一致です。検索語と Entity の対応を示します。

### ATT&CK Relationship
現在読み込んでいる ATT&CK dataset に記録された直接関係です。共通 Technique などから推定した関係は含めません。

### Investigation Lens
調査時の閲覧観点です。General は絞り込みなし。Curated Lens は調査しやすくするためのビューで、MITRE の公式分類ではありません。

### Environment Overlay
My Environment と Evidence の接点を追加表示する任意レイヤーです。リスクスコア、攻撃証拠、標的化の断定ではありません。

### Defensive Investigation Lenses
Threat Actor Profile の Dashboard-derived view です。ATT&CK Tactics を防御側の調査観点で再構成します。MITRE ATT&CK の正式分類、Control mapping、対策優先度、リスクスコアではありません。

## Profile の読み方

Profile は Entity 固有情報を優先し、Investigation Context は小さなメタ情報として扱います。

Threat Actor Profile の主要順序は次のとおりです。

```text
Techniques → Tactics → Software → Campaigns → Aliases
```

Software / Technique / Campaign も同じ原則で、上部 metrics と下部 sections の順序を揃えています。0 件は「現在の loaded ATT&CK dataset に direct relationship が記録されていない」ことを示すだけで、実世界で関係が存在しないことを意味しません。

## Security Intelligence Platform との役割分担

| Layer | Tool | 主な問い |
|---|---|---|
| Observe / Interpret | Security Intelligence Library | 何が起きているか |
| Investigate / Relate | Threat Investigation | 誰が・何を・どう使い、何と関係するか |
| Prioritize | Vulnerability Intelligence | 何を優先すべきか |
| Act | 組織の運用 / 対応 | 何を実行するか |

Threat Investigation はニュース収集ツールでも Vulnerability prioritization engine でもありません。Current Intelligence は Navigation Context として受け取り、ATT&CK Evidence と混同しません。

## Cross-tool navigation

Entity deep link:

```text
?entity=actor:G0032
?entity=software:S1242
?entity=technique:T1059.001
?entity=platform:ESXi
```

Security Intelligence Library から Navigation Context を渡す例:

```text
?entity=software:S1242&from=security-intelligence-library&context=2026-09-qilin-esxi&contextTitle=Qilin%20activity%20involving%20ESXi
```

詳細は `INTEGRATION_CONTRACT.md` を参照してください。

## 表示サイズ

右上の `Aa 文字サイズ` から `標準 (100%) / 大 (115%) / 特大 (130%)` を切り替えられます。設定はブラウザの localStorage に保存され、次回アクセス時も維持されます。ブラウザ本体のズームとは独立した Dashboard 内の表示設定です。

## Local run

```bash
python scripts/update_attack.py
python scripts/validate_data.py
python -m http.server 8000
```

`http://localhost:8000/threat-investigation-dashboard/` を開きます。`file://` 直開きでは JSON fetch が失敗する場合があります。

UI のみ更新する場合、data schema が変わっていなければ `dashboard.json` の再生成は不要です。

## GitHub Pages

推奨 repository 名:

```text
threat-investigation-dashboard
```

GitHub Actions で ATT&CK data を取得・整形・検証し、成功したデータだけを Pages に公開する構成を想定しています。

## Data source and trademark

This project makes use of MITRE ATT&CK®.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation. Use of ATT&CK data does not imply affiliation with, sponsorship by, or endorsement by MITRE.

- ATT&CK: https://attack.mitre.org/
- STIX data: https://github.com/mitre-attack/attack-stix-data
- Terms: https://attack.mitre.org/resources/terms-of-use/

## License

Dashboard source code: MIT License. See `LICENSE` and browser-readable `license.html`.

Third-party data is subject to the source provider's terms. See `THIRD_PARTY_NOTICES.md`, `DISCLAIMER.md`, and `legal.html`.

## Documentation

- `ARCHITECTURE.md` — Platform role / Observe → Investigate → Prioritize → Act
- `INTEGRATION_CONTRACT.md` — Entity deep link / Navigation Context
- `INVESTIGATION_MODEL.md` — Investigation semantics
- `ROADMAP.md` — v1.1+ candidates
- `RELEASE_CHECKLIST.md` — v1.0 release checks
- `CHANGELOG.md` — version history

## 定期更新の運用と復旧

### スケジュールと停止リスク

`Refresh ATT&CK data and deploy Pages` は毎週 **月曜日 00:15 UTC（09:15 JST）** にMITRE ATT&CKデータを更新し、検証後にGitHub Pagesへ公開します。`main`へのpushと手動実行にも対応しています。

このリポジトリは公開repositoryです。GitHubでは、**repositoryに60日間活動がないと、scheduleで起動するworkflowが自動停止**する場合があります。GitHub Actionsの実行履歴があるだけで停止リスクが解消したとは判断せず、定期的にrepositoryの活動と実行履歴を確認してください。詳細は[GitHub Docs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows)を参照してください。

運用上の確認基準は、`main`の最新コミット日を目安として次のとおりです。これは早めに確認するための目安であり、GitHubが停止を判定するrepository activityそのものとは異なります。

- **45日経過:** Actionsの最新成功日時と公開サイトのデータ更新状況を確認し、必要な保守作業を計画する。
- **55日経過:** 次の定期実行を待たず、予定済みの実作業を`main`へ反映する。更新のためだけの空コミットは作成しない。
- **60日到達前:** repositoryの活動が継続し、workflowが有効であることを確認する。

### Actions停止時の再有効化

1. repositoryの **Actions** タブを開き、左側から **Refresh ATT&CK data and deploy Pages** を選択する。
2. workflowが無効の場合、workflow画面の **…** メニューから **Enable workflow** を選択する。
3. workflow画面の **Run workflow** を開き、branchに `main` を選択して手動実行する。
4. 実行結果でATT&CK data更新、validation、Pages deployの各stepが成功したことを確認する。失敗した場合は該当stepのログを確認してから再実行する。

手動実行でサイトを更新しても、schedule自体が有効になったことを必ず確認してください。workflowの定義や実行頻度を変更する必要はありません。

### データ更新と公開状態の確認

- [Actions実行履歴](https://github.com/peridotan/threat-investigation-dashboard/actions/workflows/pages.yml)で、最新のscheduleまたは手動実行が **Success** であることを確認する。
- [公開サイト](https://peridotan.github.io/threat-investigation-dashboard/)を開き、Threat Actor / Software / Technique / Platformの検索・調査画面が表示され、データ読み込みエラーがないことを確認する。
- 調査対象を1件開き、ATT&CKのID・名称・関係性などのデータが表示されることを確認する。
- GitHubの **Settings > Pages** で公開先が `https://peridotan.github.io/threat-investigation-dashboard/` となっていることを確認する。

`dashboard.json` はActionsがATT&CK dataを更新・検証してからPagesへ公開します。画面・ドキュメントのみの変更では、データファイルの再生成は不要です。

## v1.0.4 — Suite UI v1.0
- Compact shared chrome, 1500px content width, neutral background, smaller heading and earlier investigation setup. Existing evidence, data processing and environment logic unchanged.
- Shared local font/theme preferences (no upload); canonical CSS embedded in suite-ui.css, from SIL commit 008bb7b08ef19e9ee97b6e33088dbf14fd3f0d66. Dark palette adapts legacy CSS by color role, preserving semantic hues. PR CI tests responsive UI and explicit investigation.
