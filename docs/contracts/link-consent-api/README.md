# link-consent-api 契約

連携同意フロー (フロー A) で、BFF が Emumet に対して使う同意の API の契約。**この directory が正本**。
Emumet の実装 (U1) と frontends の BFF (U2) は、[examples/](examples/) の例をそのまま写して試験に使う。

- 決定の出どころ: [D102〜D111](../../../shuttlepub/decisions/2026-12-15-emumet-link-consent-flow.md)。特に確定の方式は D111、エラーの分類と確定済みの続け方は D105、許可と `mode` は D103・D104。
- 観測の根拠: [Hydra v2.3.0 の実機確認](../../evidence/2026-12-15-hydra-consent-checks.md)。
- 範囲は同意の GET と POST だけ。署名 API は [emumet-signing-api](../../../shuttlepub/contracts/emumet-signing-api/spec.md) (別の契約。`ext.grant_id` と許可の定義はそちら)。
  連携の確認・解除・非公開の切り替え (フロー B) の API は別の契約。許可の名前、`mode`、エラーの `code` は、この契約に合わせる。
- **画面の見た目・文言・モックは含まない** (host に保存しない)。この契約が決めるのは、API の応答と、画面が従う分類だけ。
- **同じタブの往復**は V0 で観測できていない (D102)。ここの例と表は Hydra 単体の観測まで。同じタブの動きは U3 で確認する。

## 共通の約束

- エラーは `application/problem+json` で、`code` を必ず付ける (Emumet の共通の helper)。例の `problem` は `code` と拡張メンバーだけを書く (`type`・`title`・`detail` は比べない)。
- subject の一致 (Hydra で確かめた subject が今のセッションと一致すること) は、GET と POST の**すべての経路の前提** (D111)。一致しなければ 403 `not_permitted` で、確定内容も `resume_token` も verifier も含めない。
  **唯一の例外は引換** (POST `/oauth2/consent/link/switch/redeem`。D121)。元の subject とは違う有効なセッションを、引換 API 自身が確かめたときだけ成り立つ。返すのは URL だけで、Profile・確定内容・`resume_token` は返さない。消費の条件は下の表 R-X。
- **link 同意の認証**: BFF は link 同意の GET・POST で `ory_kratos_session` cookie を Emumet に転送する。Emumet は Kratos whoami の identity ID を Hydra consent request の `subject` と照合する。GET は照合対象の `subject` を得るため consent request を取得した後、画面を返す前、E9 の発行条件判定や Hydra への accept/reject より先に照合する。選択 POST は処理・accept より先に同じ照合を行い、再開 GET/POST は Hydra request から確認して保存した subject に対して照合する。cookie がない・無効、または subject が一致しない場合は 403 `not_permitted` (problem+json)。Hydra への accept/reject と `redirect_to` の返却は行わない。
- 不透明な値 (`profile_id`、`same_client_link_id`、`selection_token`、`resume_token`、`submission_id`、`redirect_to`、challenge) は、例では記号の値を使う。実際の GET の応答を例と比べるときは、これらの値を正規化してから比べる。
- 判定の順序 (確定前): subject → 権限 (組織の role。403 `not_permitted`) → 利用可否 (422 `profile_unavailable`) → 比較値 (`selection_token`) の照合 (409)。

## 同意の経路の分離 (link 用の challenge)

- **link 用の challenge**: Hydra から取得した consent request の、**信頼済みの要求 scope** (Hydra の応答の `requested_scope`。FE や要求の入力ではない) に `emumet:*` が 1 つでも含まれるもの。
- link 用の challenge は、**自動 accept しない** (GET で accept を送らない)。link の同意は、この契約の POST (選択か再開) だけで受理する。
- 既存の汎用の同意 POST (`/oauth2/consent`) の `accept: true` は、link 用の challenge では受け付けず、**400 `link_consent_required`** を返す (Hydra には何も送らない)。
- **拒否** (`accept: false`) と、link 用でない通常の同意 (booskiff を含む) は、従来どおり。変更しない。

## GET (consent request の取得)

| 結果 | 内容 |
|---|---|
| 302 / `show_consent` | link 用でない challenge だけ (今と同じ) |
| 200 `show_link_consent` | `client`、`requested`、順序付きの `groups` (下) |
| 200 `link_consent_committed {profile_name, include_private, resume_token}` | その challenge が確定済みで、subject が一致する (D105・D111)。新しい選択は出さない |
| 400 `invalid_scope` / `invalid_request` | 発行条件を満たさない要求 (下の「発行条件」)。業務の変更はなく、同意の選択は出さない |
| 403 `not_permitted` | subject が一致しない。確定内容と `resume_token` を含めない。**引換済みの challenge** (D121) で、セッションの subject が元の subject でないときも (G2) |
| 410 `consent_expired {return_origin\|null}` | 受付期限切れ (Hydra 401 `request_unauthorized`)、または未知の challenge (404)。**引換済みの challenge** (D121) で、セッションの subject が元の subject のときも (G2。Hydra には問い合わせない) |
| 5xx | 障害 (Hydra の停止・タイムアウト・その他の応答を含む) |

**`show_link_consent` の本文**

- `client`: `client_id`、`name`、`logo_uri`、`origin`、`official`。
- `requested`: `required` (必須の 3 許可の scope 名。D71 の表のとおり `emumet:sign`・`emumet:receive.inbox`・`emumet:forward.outbox`)、`private` (client が `emumet:receive.inbox.private` を要求しているか)。
- `groups`: サーバーが決めた順序の配列。各要素は `{kind: "personal", profiles}` か `{kind: "organization", org_name, role, profiles}` (`role` は `owner`・`admin`・`member`)。トップレベルの `profiles` は持たない。
  順序は、個人が先、組織は名前順、グループの中は作成順 (D102)。

**`profiles` の各要素**

| メンバー | 内容 |
|---|---|
| `profile_id`、`display_name`、`username`、`icon_url` | Profile の表示用の値 |
| `selectable`、`reason` | 選べるか。選べないとき `reason` は `org_role` (組織で Member) か `profile_unavailable` (停止など)。選べるときは null |
| `mode` | `new` (同じ client の active な link なし)、`required` (link はあるが必須の 3 許可が欠けている)、`skip` (3 つとも揃っている)。**必須の 3 許可だけ**で決める 1 つの関数の結果。非公開の設定は使わない (D104)。選べないときは null |
| `same_client_link_id` | 同じ client の active な link の ID。なければ null |
| `collection` | `{holder, host?}`。`holder` は `none`・`same_client`・`other`。`other` のとき `host` は保持している link の origin (client_id のない旧 link でも、その origin)。選べないときは null |
| `private_initial` | 非公開を受け取る選択の初期値。`new` は true、`required` は保存値、`skip` は null (確認を出さないので選択を求めない)。選べないときは null |
| `selection_token` | サーバーが発行する不透明な比較値。challenge・行為者・Profile・表示時の状態 (所有者、行為者の role、同じ client の link と `grant_seq`、保持者の link、許可) に結び付けて HMAC を付けて符号化する。FE は推測せず、そのまま POST に送る。選べないときは null |

**challenge との結び付け**: GET が成功するたびに、`link_consent_challenges` に (challenge の digest、Hydra で確かめた client_id、期限) を記録する。
`link_consent_challenges` には、別のアカウントで続けるための 4 列がある (D121): `switch_ticket_digest`、`switch_ticket_expires_at`、`switch_ticket_used_at`、`switch_subject` (引換券を発行したときの元の subject)。**GET の記録は、この 4 列に触れない** (設定する列は上の 3 つだけ)。

## POST `/oauth2/consent/link`

本文は 2 種類。

- **選択**: `{consent_challenge, submission_id, profile_id, selection_token, include_private}`。`include_private` は `mode` が `new` と `required` のときだけ使う (`skip` では無視し、保存値のまま。オフをオンにしない)。
  `submission_id` は、FE が Profile 選択画面を描くたびに作る新しい乱数 (128 bit 以上)。同じ操作の再送は同じ ID と同じ本文で送る。選び直しは新しい ID。
- **再開**: `{consent_challenge, resume_token}`。Profile も本文も受け取らない。

| 結果 | 条件 |
|---|---|
| 200 `{redirect_to, mode}` | `verified` (初回・再送・再開のすべて)。`mode` は確定時に保存した値 |
| 409 `collection_moved {profile_name}` | 確定前の照合で、権限・利用可否の判定の後、保持者が実際に**別の client の link** に移っていたときだけ (例: 表示のとき X が保持し、照合のとき別の client Y の link が保持。表示のとき保持者なし (`none`) で、照合のとき別の client Y の link が保持していた場合も同じ。E10 の (f)) |
| 409 `selection_stale` | 確定前の照合で、上以外の比較の不一致 (保持者がいなくなった `other(X) → none` を含む) |
| 403 `not_permitted` / 422 `profile_unavailable` | 権限を失った (Member・非メンバー・降格) / Profile が使えない。subject の不一致も 403 |
| 400 `invalid_scope` / `invalid_request` | 発行条件を満たさない要求 (下) |
| 422 `submission_mismatch` | 同じ提出 ID に違う本文 |
| 409 `consent_committed {profile_name, include_private, resume_token}` | 確定済みの challenge への、未記録の別の提出 |
| 409 `consent_in_progress` | 同じ提出か同じ challenge の accept を別の処理が実行中 |
| 410 `consent_expired {return_origin\|null}` | 確定前に期限切れ |
| 410 `consent_restart_required {return_origin\|null}` | 確定済みで、Hydra が受付期限切れ (401 `request_unauthorized`) を返した。**これ以外では返さない** (D105) |
| 5xx | DB・Hydra の障害。確定済みなら再試行する |

- 確定前の判定 (409 の 2 つ、403、422 `profile_unavailable`) は Hydra に何も送らず、challenge を消費せず、業務の変更も書かない。同じ challenge を GET し直せる。
- 「別のサービスと連携されました」の知らせは `collection_moved` のときだけ。
- 分類の規則: 実際に別の client の link へ移った場合 (X → Y、`none` → Y) だけが `collection_moved`。それ以外の比較の不一致 (`other(X) → none`、同じ client の link の変化など) は `selection_stale`。
- **`return_origin`** は、その challenge の `link_consent_challenges` か `link_consent_attempts` に記録した client の登録 origin だけを返す。ブラウザが送った値は使わない。記録がなければ (未知の challenge、GET を通っていない challenge) null。

### 応答を決める順序 (R1)

上から順に決める。

| 順 | 状況 | 応答と動き |
|---|---|---|
| 1 | subject が一致しない | 403 `not_permitted` (確定内容・`resume_token` を含めない) |
| 2 | 記録済みの提出で、本文が違う | 422 `submission_mismatch`。何も書かない |
| 3 | 記録済みの提出で、確定前の判定結果がある | 記録した結果をそのまま返す。challenge がその後に別の提出で確定していても同じ。判定し直さず、何も書かず、Hydra にも送らない |
| 4 | 確定した提出の再送、または有効な `resume_token` | 業務の変更は繰り返さず、下の「accept の続け方」へ |
| 5 | 未記録の提出で、challenge が確定済み | 何も書かず accept も送らず、409 `consent_committed` (別の本文で結び付け直さない) |
| 5′ | 未記録の提出で、challenge が**引換済み** (D121) | 何も書かず accept も送らず、セッションの subject が元の subject なら 410 `consent_expired {return_origin}`、そうでなければ 403 `not_permitted` |
| 6 | 未記録の提出で、challenge が未確定 | 照合して、通れば 1 回の DB コミットで確定し、accept を送る。ロックの下の再照合 (`commit` の中) でも同じ判定を行い、引換済みと分かれば 5′ と同じ応答にして何も書かない |

- **1〜5 と 5′ は、1 つのスナップショット (1 つの読み取り) で判定する**。attempt・submission・引換済みを別々に読まない。
  記録済みの提出 (確定前の拒否の 409・403・**422 `profile_unavailable`**、確定した提出) と確定済みは、引換済みに**優先する**。引換済みと判定するのは、そのどれにも当たらないときだけ。
  拒否の記録は確定の transaction の中でロックを持って行うので、引換とは直列になる。拒否は確定済みではないので、その後の引換は成り立つ (E11 の順序 DR-10)。

- 確定前の判定結果 (409 の 2 つ、403 の権限、422 `profile_unavailable`) は提出ごとに記録する。5xx は判定結果ではないので記録しない。
- 同じ提出の処理は同時に 1 つだけ。取れなければ 409 `consent_in_progress`。
- `resume_token` は、subject が一致するときの GET の `link_consent_committed` と、POST の 409 `consent_committed` だけが発行する。challenge の digest・attempt・subject に結び付けて HMAC を付ける。

### accept の続け方 (D105)

確定した提出の再送と `resume_token` での再開、確定直後の最初の accept は、同じ扱い。

- `verified` (verifier を保存済み): 保存した `{redirect_to, mode}` を 200 で返す。上書きしない。Hydra には送らない。
- `committed` (確定済みで、まだ返せる verifier を保存していない): Hydra の状態を判別せず、**常に保存した内容で accept をやり直す**。
  - Hydra が 200: その応答の `redirect_to` を、空のときに 1 回だけ保存して `verified` にし、200 `{redirect_to, mode}`。
  - Hydra が 401 `request_unauthorized` (受付期限切れ。約 30 分): 410 `consent_restart_required`。業務の変更は戻さない。
  - それ以外 (停止・応答なし・タイムアウト・5xx・他の応答): 5xx。行は `committed` のまま。
- 同じ challenge への accept は同時に 1 つだけ (取れなければ 409 `consent_in_progress`)。送るのは保存した内容だけ。
- 既知の副作用 (D105 の 6): 元の verifier がすでに使用済みだったときに限り、新しい verifier は接続元に `access_denied` で届く。接続元が受け取ったトークンと連携は有効のまま。
- 「再試行」で新しい challenge を取り直して、移動と監査をやり直すことはしない。

## 発行条件 (D105 の 5。例: E9)

refresh token を出すには、**client の登録に `refresh_token` の grant type、今回の要求に `offline_access`、accept での付与**の 3 つが必要。
登録と今回の要求のどちらかを満たさない要求は、GET では同意の選択を出さず、POST でも確定の前に、**400 の problem+json で `code` が `invalid_scope`** になる。
署名用の audience を要求していない要求は `invalid_request`、必須の 3 許可が要求されていない場合は `invalid_scope`。どれも link・`grant_id` (再同意なら旧 grant)・コレクション・監査を変えない。

**待つべき挙動**: 利用者には同意の選択を出さず、Hydra の reject を通じて接続元に OAuth のエラー (`error=invalid_scope` など) で戻す。その実装の方式は任せる。

**E9 の GET の確定処理**: 上記の認証照合の後に Hydra へ reject を送り、reject が成功した場合に限り 400 problem+json (`code` は `invalid_scope`。署名用 audience 未要求は `invalid_request`) と Hydra 応答の `redirect_to` を返す。reject が Hydra に届かない、または失敗した場合は 5xx とし、`redirect_to` は返さない。BFF は 400 応答に `redirect_to` があればそこへ遷移し、なければ失敗画面を表示する。

## 確定の中身 (D111・D103)

確定は 1 回の DB コミットで、link の作成か再利用 (同意時の snapshot の上書きを含む)、`grant_id` の切り替え、コレクションの移動、非公開の設定、監査 1 件 (`link_consented`)、固定した選択と `mode` と accept の内容、提出の記録を一緒に書く。
確定前の照合 (比較値・権限・利用可否) が通らなければ業務の変更は書かず、Hydra にも送らない (ただし、発行条件を満たさない要求は、業務の変更なしに Hydra へ reject だけを送る。上の「発行条件」)。確定した後は戻さない。

- 非公開の設定 (`receive_private`) の保存値: client が c2 (`emumet:receive.inbox.private`) を要求していなければオフ。`skip` では保存値のまま。`new` と `required` では `include_private`。
  トークンの scope は設定で変えず、要求どおりに付与する。
- accept のとき、`session.access_token` に `{link_id, profile_actor, grant_id}` を付ける (署名 API の契約 2.4)。
- 組織の Profile は Owner と Admin だけが選べる (一覧のときと確定のコミットの両方で確かめる)。

## 別のアカウントでの続け方 (D121)

同意の途中で別のアカウント (B) に替えて、同じ接続元の同じ認可要求の同意を続ける。元の challenge X は subject に結び付くので B では続けられない。B のための新しい challenge Y を、Hydra から取り直した X の `request_url` から導く。
決定は [D121](../../../shuttlepub/decisions/2026-12-15-emumet-link-consent-flow.md)。例は [E11](examples/E11.json)。

### 状態とロック

challenge X ごとの状態 (DB での判定)。

| 状態 | 判定 | 許す遷移 |
|---|---|---|
| 未発行 | attempt なし・券なし (行がない場合を含む) | 発行、確定 |
| 発行済み | attempt なし・`switch_ticket_used_at` が NULL・券あり (期限切れの券を含む) | 再発行、引換 (期限内だけ)、確定 |
| 引換済み (終了) | `switch_ticket_used_at` が NOT NULL | なし |
| 確定済み (終了) | attempt あり (committed か verified) | 既存の再送・再開だけ |

拒否を記録した提出は、確定済みに含めない。

- 発行・再発行・引換・確定は、どれも同じ challenge のキーの `pg_try_advisory_xact_lock` を、同じ transaction の中で取る。取れなければ 409 `consent_in_progress` で、券は無効にしない。ロックを取った後の文は、先に commit された変更を読む。
- Kratos・Hydra・URL の導出は、ロックを取る前に済ませる。ロックを持つ間は DB だけを扱う。
- **発行**: ロックの下で attempt を読み直し、あれば 422。そのあと 1 文で upsert する。`INSERT … ON CONFLICT DO UPDATE SET` (券の digest と期限、`switch_subject = COALESCE(既存, EXCLUDED)`) に `WHERE switch_ticket_used_at IS NULL` を付け、0 行なら 410。行がない場合は `client_id`・`origin`・`expires_at` を GET の記録と同じ規則で入れる。前の券は無効になる。
- **引換**: ロックの下で、`challenge_digest`・券の digest・未使用・DB の時刻で期限内・`client_id`・`switch_subject` が一致し、attempt がない行だけを `switch_ticket_used_at = now` にする条件付きの UPDATE を行う。ちょうど 1 行なら commit、0 行なら 409 `switch_ticket_invalid`。ロックの外の事前の検査は、応答を決めるためだけに使う。
- 期限切れの扱いは DB の時刻で決める。掃除は既存の処理に任せる。

### 応答の優先順位 (表 R)

記号: S = Kratos の subject (cookie がない・無効・Kratos の障害のときは「なし」)、H = X の Hydra の subject、O = 保存した元の subject (O = H)。
上の行から判定する。未知の challenge、Hydra の 401・404 (410 `consent_expired {return_origin}`)、上流の障害 (5xx) は、今の分類のまま。

**R-T 発行** POST `/oauth2/consent/link/switch/ticket` `{consent_challenge}` (`ory_kratos_session` cookie を転送する)

| 行 | 条件 | 応答 |
|---|---|---|
| T1 | S なし | 403 `not_permitted` |
| T2 | attempt あり | S = attempt の subject なら 422 `switch_unavailable`、それ以外は 403 |
| T3 | 引換済み | S = O なら 410 `consent_expired`、それ以外は 403 |
| T4 | Hydra が 401・404、または失敗 | 410、または 5xx |
| T5 | S ≠ H | 403 |
| T6 | link 用でない、発行条件 (E9) の違反、または再開の URL を導けない | 422 `switch_unavailable` (Hydra への reject は送らない) |
| T7 | ロックが取れない | 409 `consent_in_progress` |
| T8 | ロックの下で、attempt あり、または引換済み | 422、または 410 |
| T9 | 成功 | 200 `{"type":"link_consent_switch_ticket","switch_ticket":"<256 bit の base64url>"}`。DB には digest だけを置き、期限は 30 分。前の券は無効になる |

**R-X 引換** POST `/oauth2/consent/link/switch/redeem` `{consent_challenge, switch_ticket}` (消費するのは X9 だけ)

| 行 | 条件 | 応答 |
|---|---|---|
| X1 | S なし (照合の障害を含む) | 403 `not_permitted` |
| X2 | 行がない・券がない・digest が違う・使用済み・DB の時刻で期限切れ・attempt あり | 409 `switch_ticket_invalid` |
| X3 | S = O (元のアカウントが戻ってきた) | 403 `not_permitted` |
| X4 | Hydra が 401・404、または失敗 | 410、または 5xx |
| X5 | H ≠ O、または Hydra の client_id が行と違う | 409 `switch_ticket_invalid` |
| X6 | 再開の URL を導けない | 422 `switch_unavailable` |
| X7 | ロックが取れない | 409 `consent_in_progress` (券は有効なまま) |
| X8 | UPDATE が 0 行 | 409 `switch_ticket_invalid` |
| X9 | UPDATE が 1 行 | commit して、200 `{"redirect_to":"<url>"}` |

**G2 (同意の GET)**: 引換済みなら、S = O なら 410 `consent_expired {return_origin}`、それ以外は 403 `not_permitted`。Hydra には問い合わせない。
**5′ (選択 POST)**: 上の R1 の表のとおり。
`resume_token` による再開は変えない。引換済みの X には attempt がないので、今の規則のまま 403 になる。
消費の後に応答が失われた場合、再読み込みは G2 で 403、続く引換は X2 で 409。URL は出し直さない。

### 再開の URL の導出と検査

**Emumet**: 純関数 `derive_resume_url(request_url, client_id, authorize_endpoint)` で導く (T6 と X6 で同じ関数)。

- `authorize_endpoint` は、既存の `HYDRA_ISSUER_URL` の origin に、path (末尾の `/` を除く) と `/oauth2/auth` をつないだもの。新しい環境変数は足さない。
- 次をすべて満たすことを確かめる: `request_url` が絶対 URL で、http(s) で、userinfo がない。origin と path が endpoint と**完全に一致**する。`client_id` がちょうど 1 つで、Hydra の client と一致する。
- `prompt` をすべて除いて `prompt=login` を 1 つ付ける。ほかのパラメータは順序を保ち、fragment は落とす。

**BFF**: 次をすべて確かめてから進む。絶対 URL で userinfo がない。origin が `new URL(HYDRA_PUBLIC_URL).origin` と一致する。pathname が「`HYDRA_PUBLIC_URL` の path (末尾の `/` を除く) + `/oauth2/auth`」と完全に一致する。`prompt` がちょうど `["login"]`。fragment がない。

**除外できる範囲**

| 不一致の種類 | 扱い |
|---|---|
| `request_url` の形、origin、path、scheme、`client_id` | 発行のとき (T6) に 422 で除外し、ログアウトしない |
| Emumet の `HYDRA_ISSUER_URL` と BFF の `HYDRA_PUBLIC_URL` の不一致 (配備の誤り)、または Hydra の想定外の値 | 引換の後にしか分からない。券は消費済みになり、BFF は失敗画面・cookie の削除・警告ログで終わる。接続元からやり直す |

2 つの設定が同じ公開 endpoint を指すことは、配備の前提 (D121)。

### BFF の扱い (frontends の emumet-web・auth-bun)

**押したとき** (BFF の `POST /oauth2/consent/switch`): CSRF を確かめる。戻り先を決める (challenge が戻り先の検査を通れば `/login?return_to=<同意 URL>`、通らなければ `/login`)。
発行を呼び、200 で、かつ Kratos の logout が成功したときだけ、ログアウトの cookie の削除と引換券の cookie を付けて 303 で戻り先へ。発行が 200 でない、通信に失敗した、Kratos の logout が成功しないときは、Set-Cookie を付けず 303 で戻り先へ (今と同じ遷移)。

**引換券の cookie** (`ratcap_switch`、`Path=/oauth2/consent; HttpOnly; SameSite=Lax; Max-Age=1800`、https では `Secure`): 値は封印した `{kind:"switch", v:1, ref: sha256(challenge) の base64url, ticket, exp}`。同名が複数・改変・`kind` 違い・期限切れは、cookie がないものとして扱う。

**引換を頼む条件**: 同意の GET が 403 で、有効な券の cookie の `ref` が URL の challenge と一致するときだけ。

| 引換の結果 | BFF の動き | cookie |
|---|---|---|
| 200 で、上の検査に通る | その URL に 302 | `Max-Age=0` で消す |
| 200 だが、検査で拒否する | 失敗画面と警告ログ | 消す (消費済み) |
| 409 `switch_ticket_invalid`、410、422 | 失敗画面 | 消す |
| 403、409 `consent_in_progress`、5xx、通信の失敗、応答なし | 失敗画面 | 残す (消費前なら、再読み込みで再試行できる) |

失敗画面は、既存の連携同意の失敗画面。次の 2 つは別の項目で、どちらも session の cookie は変えないので B のままで、復旧後に再読み込みすれば、未消費の券で Y に進める。

- **切替の経路の最初の GET の障害**: 有効な券の cookie の `ref` が URL の challenge と一致するときだけ、X の GET の通信失敗 (例外・タイムアウト) と 5xx は、汎用の 502 ではなく失敗画面にして、cookie を残す。引換は試さない (試すのは 403 のときだけ)。この経路に当たらない GET (cookie なし・無効・`ref` 不一致) は今のまま。
- **引換 API の障害**: 上の表の最後の行。

認証世代 (emumet-web の実モード。切替の前に始まった A の callback・応答・refresh の書き戻しを A として認証しない仕組み) は BFF の実装で、この契約の API には現れない (D121)。

## 例 (examples/)

| ファイル | 内容 |
|---|---|
| `E1.json` | 同じ client の link なし・保持者なし (`new` / `none`)。非公開の初期値はオン |
| `E2.json` | 同じ client の link なし・別の client X が保持 (`new` / `other`)。X からコレクションを移す。`collection_moved` の例 |
| `E3.json` | 必須の 3 つが揃っている (`skip` / `same_client`)。非公開は保存値 (オン) |
| `E4.json` | link あり・別の client X が保持 (`required` / `other`)。X から戻す |
| `E5.json` | link あり・保持者なし (`required` / `none`)。非公開の保存値はオフ。コレクションを付け直す |
| `E6.json` | E3 と同じで保存値がオフ。`include_private=true` が来ても無視する |
| `E7.json` | 組織で自分は Member。選べない (`org_role`)。403 `not_permitted`。一覧の後の降格も 403 |
| `E8.json` | client_id のない旧 link が保持。旧 link から移し、旧 link は再利用しない |
| `E9.json` | 発行条件の負例 (登録は refresh を許すが、今回の要求に `offline_access` がない)。新規・再同意・audience の未要求 |
| `E10.json` | 提出・再送・再開・確定後の障害 (a〜f)。(a) 確定前の競合、(b) 409 の応答喪失と R1、(c) 確定後の再試行 (停止中は 5xx、復旧後は 200 か 410)、(d) 再開 (`resume_token`。`new` と `skip`。別 subject は 403)、(e) `other(X) → none` は `selection_stale`、(f) `none` → 別の client Y が保持は `collection_moved` |
| `E11.json` | 別のアカウントで続ける (D121)。発行 (R-T)・引換 (R-X) の各行、GET の G2、選択 POST の 5′、再開の URL の導出 (正例 5・負例 7)、順序の列 (DR-1・2・4・6・9・10)、応答を失った後の X2、効果 (Hydra への accept と業務のコミットは 0) |

各例の読み方: `premise` は GET の前の状態、`get` は GET の応答、`post` はそれに基づいて作る POST、`success` は成功のときの結果 (`committed` は確定の中身)、`stale` は比較値が古いときの結果。
E10 の `effects` は累積で、`business_commits` は業務変更のコミット回数、`hydra_accept_puts` は Hydra への accept の送信回数 (失敗を含む)。
例には画面の文言を含めない。

## 受入との対応

- U1: GET・POST・最終の許可が例と一致する。実際の GET の応答を、ID を正規化して例と比べる。故障注入は実 Hydra v2.3.0 でも行う。
- U2: 例の GET を BFF に流し、BFF が作る POST が例の POST と一致する。比較値が古い例は、409 の分類どおりに扱う。
- U3: 実際の BFF・Emumet・Hydra・Kratos で、往復と、E10 の (a)〜(d) を通す。同じタブの往復 (V0-B) も U3 で確認する。
- U7A (`link-consent-switch-account-server`、Emumet): 発行・引換・G2・5′ が E11 と一致する。順序の列は別接続と停止点で再現する。実 Hydra v2.3.0 では、元の state と verifier で Y が確定し、sub が B になる。
- U8 (`link-consent-switch-account-web`、frontends): BFF が E11 の BFF の扱いのとおりに動く。実際の BFF・Emumet・Hydra・Kratos で、切替・戻る・失敗・旧セッションの復活を通す。
