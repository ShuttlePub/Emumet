# 登録保護の readiness (D15 / E15c)

登録ゲート (E15a) の観測入力を**実際の検証 API の結果**から作るための adapter と、Turnstile Siteverify adapter、管理者の実検証 API をまとめる。
保護の所在は host ADR `registration-protection-placement` (2026-11-10 Accepted) と D127 のとおりで、登録者のメール所有は
**Kratos がメールのコードで確かめ** (§4)、BOT は「Emumet の webhook + Turnstile Siteverify」。

Kratos registration hook への配線・hook 認証・継続 probe の周期実行・hook 時の最新評価は
[registration enforcement](registration-enforcement.md) が扱う。**health・ファイルの存在・HTTP 200・SMTP 250 だけでは
`operational` にならない。古い成功を無期限に使わない。**

## 1. 設定 (サーバー側のみ。secret は DB に保存しない)

| 環境変数 | 内容 |
|---|---|
| `REGISTRATION_TURNSTILE_SITE_KEY` | サイトキー (非 secret。generation に含まれる)。 |
| `REGISTRATION_TURNSTILE_SECRET` / `_SECRET_FILE` | Siteverify の secret。両方指定は設定不備 (`invalid_configuration`)。 |
| `REGISTRATION_TURNSTILE_EXPECTED_HOSTNAME` | **必須**。Siteverify 応答の `hostname` と照合する。 |
| `REGISTRATION_TURNSTILE_EXPECTED_ACTION` | 任意。設定すると応答の `action` と一致を要求する。 |
| `REGISTRATION_TURNSTILE_TOKEN_MAX_AGE_SECS` | `challenge_ts` からの許容秒数 (既定 300、1〜3600)。 |
| `REGISTRATION_TURNSTILE_ENABLED` | `false`/`0`/`off`/`no`/`disabled` で明示無効 (`disabled`)。 |
| `REGISTRATION_SMTP_HOST` / `_PORT` | SMTP サーバー。ポートの既定は STARTTLS=587、`tls`=465。 |
| `REGISTRATION_SMTP_TLS` | `starttls` (既定。STARTTLS を必須にし、平文へ降格しない) または `tls` (implicit TLS)。**平文は本番の読込では選べない** (テストビルドのみ)。 |
| `REGISTRATION_SMTP_USERNAME` / `_PASSWORD` / `_PASSWORD_FILE` | 認証。username と password は両方指定するか、両方省略 (認証なしの内部 relay)。 |
| `REGISTRATION_EMAIL_FROM` | 差出人 (`no-reply@example.com` または `Name <addr>`)。 |
| `REGISTRATION_EMAIL_CANARY_ADDRESS` | 承認済み canary mailbox (管理者の入力なし検証の送信先。受信確認は求めない)。未設定ならメールは `unverified` のまま。 |
| `REGISTRATION_EMAIL_ENABLED` | 明示無効。 |
| `REGISTRATION_PROTECTION_SUCCESS_TTL_SECS` | business success の有効期間 (既定 86400)。 |
| `REGISTRATION_PROTECTION_PROBE_MAX_AGE_SECS` | 最後の検証からの許容秒数 (既定 600)。 |

- **すべて未設定は `configuration_invalid` (`not_configured`)** で、起動失敗ではない。設定不備 (hostname 欠落・不正な host/port/from・secret 欠落・
  username だけ指定など) も起動失敗にならず、readiness が `configuration_invalid` と理由 (`invalid_configuration` / `missing_secret` ...) を返す。
- secret・SMTP パスワードは DB・API 応答・ログ・エラー・通知のどこにも出ない。`Debug` も伏せる。

### 設定世代 (generation)

保護ごとに、provider・enabled・非 secret の設定値 (host/port/TLS/username/from/canary、site key/hostname/action/期限) と secret の
fingerprint から **決定的に** 導く (SHA-256 の先頭 128 bit。値は長さ接頭辞つきで連結)。設定が 1 つでも変われば generation が変わり、
旧 generation の **readiness の成功は無効** になる。登録者の Kratos のコードの確認は generation に依存しない (登録前の challenge と proof は廃止)。secret の `fingerprint` はドメイン分離した SHA-256 の先頭 48 bit
(非 secret として API に出る)。**弱い secret は総当たりで照合され得る**ので、十分長いランダム値を使うこと。

## 2. readiness の意味と評価

`GET /api/v1/admin/registration-gate/protections` の `status` は **その時刻・現在の設定で毎回再評価**した値 (DB の記録は評価の素材)。

| status | 意味 |
|---|---|
| `operational` | 当該 generation に束縛された business success が鮮度内。**E15a では configured=true・Healthy** |
| `temporarily_unavailable` | 設定は失っていない一時障害 (429/5xx/timeout/接続失敗/不正応答/SMTP 4xx)。configured=true・Unhealthy。同じ範囲の成功で戻る (時間経過だけでは戻らない) |
| `unverified` | 未検証・設定変更後 (`generation_changed`)・成功期限切れ (`success_expired`)・probe 停止 (`probe_stale`、**既知の障害が無いときだけ**)・business success なし (`no_business_success`)。configured=true・Unknown |
| `configuration_invalid` | 未設定・空設定・明示無効・無効な secret・SMTP 認証/設定/TLS 不正。**configured=false**。旧成功は使わない。両保護がこの状態なら E15a が設定喪失として停止 latch |

評価 (`kernel::evaluate_readiness`, 時刻は引数):

1. 設定が使えない → `configuration_invalid`
2. 記録なし / generation 不一致 → `unverified`
3. **保持している既知の障害** (範囲ごと: 接続範囲・配送範囲) があれば、鮮度に関係なく最も悪いものを返す (`configuration_invalid` > `temporarily_unavailable`、同格なら新しい方の理由)
4. 最後の検証が `probe_max_age` 以上前 → `unverified` (probe 停止。**期限ちょうどは期限切れ**)
5. 当該 generation の business success が `success_ttl` 内なら `operational` (`valid_until` = min(成功期限, 最後の検証 + probe_max_age))、そうでなければ `unverified`

### 単調性の原則と網羅表

**より悪い既知状態は、それを解消する証拠か generation の変更でしか改善しない。** 後続のより軽い失敗 (`configuration_invalid` の後の timeout)、時間の経過 (鮮度切れ)、対話を伴わない成功 (code 確認)、検証していない段階の成功では、解除も軽減もされない。

#### 証拠 (どの段階を、いつ検証したか)

検証結果 (`ProviderResult`) は分類に加えて **証拠** を持つ: `stage` = 検証した (失敗では失敗した) SMTP の段階 (`connect` < `start_tls` < `auth` < `mail_from` < `rcpt` < `data`)、`observed_at` = その SMTP 対話が実際に行われた時刻 (記録時刻ではない)。HTTP provider (Turnstile) は段階を持たないので、失敗を `connect`、成功を `data` (全段階) として扱う。

- **障害の保持**: 失敗は段階で範囲に分かれる。`connect`〜`mail_from` = 接続範囲 (`connection_failure`)、`rcpt`・`data` = 配送範囲 (`delivery_failure`)。それぞれ分類・理由・失敗した段階・観測時刻を保持する。同じ範囲に複数の失敗が来たら、分類と理由は最も悪い方 (同格なら新しい方)、段階と観測時刻は **最も遅いもの** を保持する (どれも覆う成功だけが解除する)。
- **解除の規則**: 成功が既知の障害を解除できるのは、**成功の段階が障害の段階を覆い (`success.stage >= failure.stage`)、かつ成功の証拠時刻が障害の観測時刻より後** のときだけ。両方が必要で、記録時刻 (遅れて届いた古い結果) は順序の根拠にならない。
- **Kratos のコードの確認には適用しない**: 登録者のコードの確認は Email の readiness を変えない (鮮度の更新も障害の解除もしない)。過去に送ったメールの確認は、現在の SMTP の復旧の証拠ではない。
- **probe**: 宛先を提示せず **MAIL FROM まで** 検証する (接続 → STARTTLS → 認証 → MAIL FROM → RSET → QUIT。メールは送らない)。成功の証拠は `mail_from` 段階・MAIL FROM 成功した対話の開始時刻を保守的下限とする時刻で、接続範囲の障害 (MAIL FROM を含む) を解除できるが、RCPT・DATA の障害は覆えない。
- **canary の配送成功**: DATA を受理された時刻を証拠時刻とし、`data` 段階 (全段階) を覆う。**RCPT・DATA の障害は canary の新規送信の成功 (DATA 受理) でのみ解除される。**
- `attempt_rejected` は何も変えず、記録もしない。

配送範囲 (RCPT 段階) の障害 × 最新の接続結果 (probe の成功は `mail_from` 段階) × 時間・generation の全組合せ (`kernel` の `readiness_is_monotonic_over_every_combination` が期待値を手書きで網羅する。E15a への観測 = (configured, healthy))。段階 × 成功の段階 × 証拠時刻の順序の全組合せは `a_success_clears_a_failure_only_when_it_covers_the_stage_and_is_later` が手書きの覆い行列で網羅する:

| 保持する配送障害 | 最新の接続結果 | 通常 (鮮度内) | 鮮度切れ | generation 変更 |
|---|---|---|---|---|
| なし | accepted | operational (true, Healthy) | unverified `probe_stale` (true, Unknown) | unverified `generation_changed` (true, Unknown) |
| なし | temporary (timeout 等) | temporarily_unavailable (true, Unhealthy) | 同左 (据え置き) | 同上 |
| なし | invalid (無効 secret 等) | configuration_invalid (**false**) | 同左 (据え置き) | 同上 |
| なし | 未観測 | operational | unverified `probe_stale` | 同上 |
| temporary | accepted | temporarily_unavailable (配送障害の理由) | 同左 (据え置き) | 同上 |
| temporary | temporary | temporarily_unavailable (新しい方の理由) | 同左 | 同上 |
| temporary | invalid | configuration_invalid (**false**) | 同左 | 同上 |
| temporary | 未観測 | temporarily_unavailable | 同左 | 同上 |
| invalid | accepted | configuration_invalid (**false**, 配送障害の理由) | 同左 | 同上 |
| invalid | **temporary** | **configuration_invalid (false)**。timeout で一時障害へ軽くならない | 同左 | 同上 |
| invalid | invalid | configuration_invalid (新しい方の理由) | 同左 | 同上 |
| invalid | 未観測 | configuration_invalid | 同左 | 同上 |

両保護が `configuration_invalid` (configured=false) になると E15a の設定喪失の停止 latch が成立し、復旧しても自動では再開しない (管理者の手動再開)。この性質を、既知の設定喪失が後続の timeout で観測上消えないこと、で守る (application の実 DB テスト `a_known_configuration_loss_survives_a_later_timeout_and_the_latch_needs_a_manual_resume`)。

`accepted` は「資格情報・接続が受理された」(SMTP 250・負の probe で secret が受理された等) で、**operational の根拠にならない**。

### 分類表 (ADR の失敗分類の実装)

| 条件 | 分類 | E15a の観測入力 |
|---|---|---|
| 未設定/空/明示無効、invalid/missing secret、SMTP 認証 (530/534/535/538)・認証以外の 5xx・TLS 不正 | `configuration_invalid` | configured=false |
| token 不正・duplicate・hostname/action 不一致・期限切れ token、**公開要求の送信 (`SendPurpose::Registration`) で宛先提示後 (RCPT コマンド送信以降) に起きた SMTP の失敗すべて** (RCPT・DATA の全コード・その段階の timeout/切断。550-554 は `recipient_rejected`、それ以外は `recipient_deferred`)。管理者 canary では同じ失敗を下の provider 障害として扱う | `attempt_rejected` | **観測を変えない (記録もしない)** |
| HTTP 429/5xx、timeout/DNS/connect/TLS、不正な provider 応答、SMTP の接続失敗/timeout/4xx/421 (宛先提示前の段階、または **管理者 canary の全段階** (RCPT・DATA・timeout・切断を含む)) | `temporarily_unavailable` | configured=true・Unhealthy |
| business success + generation/鮮度一致 | `operational` | configured=true・Healthy |
| 設定変更後/成功期限切れ/probe 停止 | `unverified` | configured=true・Unknown |

- HTTP provider の 429/5xx と SMTP の全 5xx は同一視しない。SMTP は失敗した**段階** (接続・認証・MAIL FROM・RCPT・DATA) を保持して分類し、**分類は送信の目的で分ける**: 公開要求 (`Registration`) では宛先提示後 (RCPT コマンド送信以降) の失敗をコード・段階・timeout・切断を問わずすべて attempt_rejected とし、provider の障害を示せるのは宛先提示前 (接続・STARTTLS・認証・MAIL FROM) の失敗だけ。管理者 canary (`Canary`、固定の承認済み宛先で攻撃者が選べない) では全段階の失敗を provider の障害として分類する (4xx・timeout・切断は一時障害、認証失敗・5xx (canary 宛先の 550 系を含む)・設定不備は設定不正)。MAIL FROM の拒否・DATA の 5xx などの「configuration_invalid」は canary と宛先提示前の段階での分類である。MAIL FROM の 550 (送信者不許可)・DATA の 5xx・接続/認証段階の 55x は宛先拒否ではなく `configuration_invalid` (readiness を健全のままにしない)。
- 一方の保護が故障しても他方は独立に評価される (`observation_from_readiness` は保護ごとに導く)。

## 3. bootstrap と継続検証の設計

**operational の唯一の根拠は business success**。bootstrap (未検証からの初回) と継続検証 (有効期限内の維持) は次のとおり。

### bot (Turnstile)

- **bootstrap (入力なしの管理者 [再検証])**: 管理者が `POST .../protections/bot/verify` `{}` を実行する (d15-q05: 設定が有効なだけでは足りず、有効な保護について実際に検証 API が応答することを確認して初めて準備済み)。widget の token も canary の code も要らない。Emumet は **有効でない固定のダミー token** で Siteverify を呼び、応答の本文 (HTTP status ではなく) で判定する (有効でないダミー token + 有効 secret → `invalid-input-response`、無効 secret → `invalid-input-secret` は E15b の実応答と公式テストキーでの**実測上の前提**で、公式ドキュメントは secret と response の検証順序を保証していない。live テストで継続確認する):
  - `invalid-input-response` (・`missing-input-response`・`timeout-or-duplicate`、または成功) = **secret は有効で API が応答した** → `business_success` を当該 generation に記録し `operational`。
  - `invalid-input-secret` / `missing-input-secret` = `configuration_invalid` (準備済みにならない)。
  - 429/5xx/timeout/接続失敗・不正な本文・**secret の有効性を示さない応答 (`bad-request` だけ・未知の error code。既知の code に未知の code が混在する応答も同様) = `temporarily_unavailable`** (secret の error が混在する場合は設定不正が優先)。HTTP 200 だけを根拠にしない。
  周期の probe は新しい generation を bootstrap できない (管理者の検証を済ませた generation の鮮度更新だけ)。
- **bootstrap (入力なしの管理者 [再検証])**: 管理者が `POST .../protections/email/verify` `{}` を実行すると、**固定の承認済み canary 宛へ実際に送信**し、SMTP の **DATA 受理** を `business_success` として当該 generation に記録する (`operational`)。canary の受信確認 (code の入力) は求めない。宛先は固定で、登録者の入力を宛先にしない。challenge も proof も作らない。各段階 (接続・STARTTLS・認証・MAIL FROM・RCPT・DATA) の失敗は分類して記録し、準備済みにならない。MAIL FROM までの受理や接続 probe だけでは business success にならない。canary 未設定なら接続 probe の結果だけを記録し `unverified` のまま (`canary_not_configured`)。
- **継続検証**: 接続・認証・MAIL FROM の probe (`run_registration_protection_probe`) と canary の配送 (宛先を伴う RCPT/DATA の再検証)。Kratos のコードの確認は Email の readiness を変えない。
- **障害の解除は証拠で決まる** (上の「証拠」): probe は接続範囲 (MAIL FROM まで) の障害だけを、canary の新規送信の成功 (DATA 受理) は RCPT・DATA を含む全段階の障害を、証拠時刻が障害より後のときに解除する。operational へ戻る (BOT のみへの縮退が解除される) のは、保持している障害がすべて解除され、かつ `success_ttl` 内の business success があるとき。設定変更 (generation 変更) で保持された障害は破棄される。
- canary は固定の宛先にだけ送る。provider の健全性と、登録者ごとのメール所有の確認 (Kratos) は分離されている。一回の配送成功から全宛先への到達は保証しない。

### 周期実行は E15d

継続 probe と **canary の配送再検証** を `probe_max_age` (既定 10 分) より短い周期で回すのは E15d (scheduler)。**RCPT・DATA の障害は canary の新規送信の成功でしか解除されないので、canary 配送再検証の周期実行が、配送障害・設定喪失からの自動復旧 (自動再開) の前提になる**。それが無い間は管理者が canary を手動で検証する。**それまでは bootstrap から 10 分で `unverified` (probe_stale) に戻る**のが仕様どおり (古い成功を使わない)。
成功の有効期間 `success_ttl` (既定 24 時間) は、probe が続いていても成功が古ければ operational にしないための上限。

### 実 credential が無い場合

実 Turnstile 資格情報・実 SMTP アカウント・canary mailbox が無い環境では、その保護は `unverified` (または `configuration_invalid`) のままで effective にならない。公式テストキー・ローカル SMTP 模擬は
protocol と分類の検証であり、**本番 credential の ready 証明ではない**。

## 4. 登録者のメール所有の確認 (Kratos のコード)

登録前の email challenge / proof と公開 API (`/api/v1/registration/email-challenges`) は廃止した (D127)。登録者は Kratos の code method で
6 桁のコードを受け取り、入力して登録する。

- コードの有効期間は 10 分、入力の試行は flow ごとに 5 回まで (Kratos)。
- コードの送信の上限は Emumet の認証メールの permit ([auth mail](auth-mail.md)) と BFF が持つ (送信元単位の上限は BFF)。
- hook は Kratos の context から `email_verified` を受け取る。false なら gate や override に関係なく拒否し、true なら Email の条件を満たす。
  Email の readiness は書かず、generation も照合しない。Email の readiness はゲートの判定 (どの保護が有効か) には今までどおり使う。
- BOT の token は今までどおり hook で Siteverify により検証する (§5)。

## 5. Turnstile Siteverify adapter

- `POST https://challenges.cloudflare.com/turnstile/v0/siteverify`。**HTTPS 固定・redirect 追従なし・proxy 不使用**・接続 2 秒/全体 3 秒の timeout (E15d の hook 全体 5 秒以内)・応答本文 16 KiB 上限。
  base URL の差し替えは `cfg(test)` / `test-mode` ビルドにだけ存在し、本番設定から有効化できない。
- 応答の写像 (`classify_siteverify`。E15b の実応答 `e2e/registration-guard/evidence/provider.json` を fixture 化):
  HTTP 200 でも `success:false` は失敗。`missing/invalid-input-secret` → `configuration_invalid`、`invalid/missing-input-response`・`timeout-or-duplicate`・`bad-request` → `attempt_rejected` (provider 全体を障害扱いしない)、
  `internal-error`・429/5xx・timeout・接続/TLS 失敗・不正な応答 (JSON でない・`success` 欠落・未知の error code・3xx・本文超過) → `temporarily_unavailable`。
  `success:true` は hostname (大文字小文字を区別しない)・action (設定時)・`challenge_ts` の鮮度 (未来 60 秒超も不可) がすべて合致して初めて `business_success`。secret 起因と token 起因の error code が同居したら secret を優先。
- 空・過大な token は provider を呼ばずに `attempt_rejected`。secret・token・応答本文はログ・エラー・分類に出さない。
- 公式公開テストキー (`1x…AA` 等) での実 API 検証は `#[ignore]` の `live_turnstile_official_test_keys` (外部ネットワークが必要なため通常は実行しない)。

## 6. SMTP adapter

lettre の `AsyncSmtpConnection` (tokio + native-tls) で、接続 → STARTTLS → 認証 → MAIL FROM → RCPT → DATA の各段階を自前で順に実行する (失敗段階を分類に使うため)。STARTTLS 必須の既定で、サーバーが STARTTLS を提供しなければ平文へ降格せず `configuration_invalid`。1 回の送信・probe には全体の期限 (10 秒。接続から DATA 受理/NOOP まで) を掛ける。QUIT は期限とは別に短く (2 秒) 待ち、DATA 受理後に QUIT が無応答でも確定済みの結果 (送信成功) を覆さない
(lettre の timeout は無応答のサーバーに効かない場面があるため)。宛先は `NormalizedEmail` で検証してから SMTP に渡す (SMTP コマンド注入・複数宛先を許さない)。

## 7. 管理者 API

すべて `instance:administrate` (E15a と同じ判定) のみ。非管理者は 401/403。応答に secret・token・proof・登録者メールは含まれない。

| API | 内容 |
|---|---|
| `GET /api/v1/admin/registration-gate/protections` | 保護ごとの provider・enabled・generation・fingerprint・status・reason・checked_at・valid_until と、最後の検証 (business 結果・reason・transport 分類・最後の成功・generation 一致) |
| `POST /api/v1/admin/registration-gate/protections/{protection}/verify` | 実検証の即時実行 (初回 bootstrap・再検証)。`protection` は `email` / `bot`。**body は空の `{}` だけ** (旧 `token` / `challenge_id` / `code` は廃止。未知のフィールドは 400)。business 結果と transport 分類の両方を返し記録する。応答の `pending_challenge` は互換のため残るが常に `null`、`disposition` は `completed` / `canary_not_configured` |

運用手順の例: サーバー設定を投入して再起動 → `GET .../protections` で generation と `unverified` を確認 → bot は `verify {}` → email は `verify {}` (どちらも入力なし。canary への実送信の DATA 受理と、Siteverify の secret 有効の応答が証拠) →
両方 `operational` を確認 → gate を開く (`/registration-gate/open`)。設定を変更したら generation が変わり `unverified` に戻るので再検証する。

## 8. hook との接続

- 観測入力の反映: `RegistrationProtectionReadinessUseCase::sync_registration_observation(_at)` (`RecordRegistrationObservationUseCase` 経由のみ)。probe: `run_registration_protection_probe(_at)`。時刻を引数にした評価: `registration_protection_readiness_at` / `registration_observation_at`。
- hook から: `verify_registration_bot_token` (内部 use case で HTTP の書込口ではない)。メールは hook の `email_verified` を使う (§4)。
- 既知の未対応: (1) 成功対話の開始時刻を解除の下限にしない (並行する前段障害と後段成功の順序の保守化)、(2) Turnstile の `observed_at` は呼出経路で HTTP の前後に揺れる (adapter での保守的な対話時刻の明示)。いずれも fail-closed 側ではなく解除側の精緻化。

## 9. 試験

- kernel: 評価・分類・TTL・期限境界の判定 (純粋)。
- driver (実 DB): readiness 記録・並行書込、期限境界、E15a 観測入力の反復で revision・通知が増えないこと。
  adapter: 設定読込・generation、Turnstile の分類 (実応答 fixture)・wiremock 経由の実 HTTP (timeout・429/5xx・redirect・本文上限)、SMTP のローカル模擬サーバー経由の実送信
  (認証失敗・宛先拒否・一時障害・接続失敗・timeout・STARTTLS 必須)。
- application (実 DB・fake provider): 入力なし bootstrap・鮮度 (注入時刻)・設定変更・復旧・一方故障。
- server (実 DB): 認証・認可・入力検証・応答の秘匿・OpenAPI。
- 実行: `DATABASE_URL=... cargo test --workspace`。実 Turnstile (公式テストキー): `cargo test -p driver live_turnstile -- --ignored`。

## 10. 未検証・制約

- 実 SMTP サーバーとの TLS handshake・実メール配送・canary mailbox での受信、本番 Turnstile 資格情報と widget 発行の token は未検証 (資格情報を取得していない)。
- 運用影響: provider が `temporarily_unavailable`/`configuration_invalid` になると、BOT が健全ならメール保護は一時的に必須から外れる (E15a の「健全な対策のみ必須」)。その間も Kratos のコードの確認 (`email_verified`) は必須。メール障害の通知 (`protection_degraded` 等) を運用で確認すること。

## E15d periodic maintenance refinement

The initial generation bootstrap (the administrator's input-less verification) is unchanged. After it succeeds, periodic
fixed-canary SMTP DATA acceptance / interpreted Siteverify probe responses may
renew readiness and recover even after business TTL expiry. MAIL FROM alone and
public recipient attempts cannot do so. Successful exchange evidence uses its
start time as a conservative lower bound. See
[enforcement preparation](registration-enforcement-preparation.md) for the opt-in
worker, persistent scheduling, proof enforcement and remaining production scope.
