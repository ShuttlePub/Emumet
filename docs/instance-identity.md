# instance identity と instance 署名鍵 (P1 post-relay, K1)

Emumet が ShuttlePub の home へ転送するリクエストの署名者は、Profile ではなく **instance actor** です。この文書は K1 (`emumet-instance-identity`, Emumet#116) が導入する identity・鍵・公開文書の仕様と運用です。転送契約そのもの (envelope・外側署名・受け手の検証手順) の正本は host の `intents/shuttlepub/contracts/emumet-post-relay/` です (C0)。

## 1. 公開される actor

- `GET {PUBLIC_BASE_URL}/ap/instance` (匿名)。`Content-Type: application/activity+json`。
- `id` は `{PUBLIC_BASE_URL}/ap/instance`、`type` は `Application`。Profile actor (`/ap/profiles/{nanoid}`) ではなく、Profile の鍵とも別物です。
- `publicKey` は**配列**です。各要素は `id` (key id URI)・`owner` (= instance actor の id)・`publicKeyPem` を持ちます。複数の公開鍵を同時に表現できます (ローテーション用)。公開されるのは**失効していない鍵すべて** (署名に使う active 1 本と、署名には使わないが公開を続ける retired の鍵) です。K1 が作るのは active な 1 本だけなので、K1 単体では 1 本だけが公開されます。
- key id URI は `{PUBLIC_BASE_URL}/ap/instance#key-{opaque-id}`。`opaque-id` は鍵ごとに 1 回だけ生成するランダムな 32 桁 16 進で、**再利用しません** (DB の主キー・`key_id_uri` の UNIQUE、行は削除不可)。
- すべての URL は設定 (`PUBLIC_BASE_URL`) から生成します。要求の `Host` ヘッダは使いません。
- 秘密鍵・暗号化済み秘密鍵・KDF の salt などは公開しません。公開するのは公開鍵 PEM だけです。
- 保存済みの identity が設定と食い違う、または鍵が壊れている場合、この route は 500 を返します (誤った URL の文書を返しません)。

## 2. 保存

migration `20261122000100_instance_identity.sql` (追加のみ。既存テーブルは変更しません)。

| テーブル | 内容 |
|---|---|
| `instance_identity` | deployment に 1 行 (`singleton` が主キーかつ `CHECK (singleton)`)。作成時の `public_origin` を保持 |
| `instance_signing_keys` | 鍵。`id` (opaque)・`algorithm`・`encrypted_private_key` (JSONB)・`public_key_pem`・`key_id_uri` (UNIQUE)・`revision`・`retired_at`・`revoked_at` |

- **署名に使う状態と公開する状態は別です。** 鍵は次のどれかです (上から判定し、先に当たったものとする。migration `20261224000001_key_lifecycle_state.sql`)。

  | 状態 | 条件 | 署名 | 公開 |
  |---|---|---|---|
  | revoked | `revoked_at` あり | しない | しない |
  | retired | `retired_at` あり | しない | する (過去の署名を検証できるように) |
  | active | `activated_at` あり | する | する |
  | published | `published_at` あり | しない | する (事前公開。配列に入る) |
  | prepared | どれもない | しない | しない |

- **active 鍵は 1 本、未 active (prepared・published) の鍵も最大 1 本**: 部分 UNIQUE index。retired・revoked の鍵の数に制限はありません。active から retired / revoked へ動かすのはローテーション (E1。`docs/key-operations-runbook.md` の 9 章) だけで、通常は事前公開 (既定 15 分) の後に切り替え、旧鍵を retired にする時点で暗号文を消し (`erased_at`)、約 1 日 (24 時間) 後に revoked にします。即時の切替は旧鍵を revoked にして消します。
- identity と鍵の素材・識別子は不変です。`instance_identity` の UPDATE / DELETE / TRUNCATE と、`instance_signing_keys` の DELETE / TRUNCATE、および状態の列・`pw_version`・`revision`・`undecryptable_*` 以外の列の UPDATE は trigger が拒否します (暗号文は、新しい master key 版への再暗号化と、消去 (NULL) だけを許します)。黙った再生成・差し替えを DB 側でも防ぎます。
- 秘密鍵は Profile 鍵と同じ RSA-3072 生成 (aws-lc-rs)・Argon2 + AES-GCM による暗号化を再利用し、同じ master key password (`/run/secrets/master-key-password`、開発では `./master-key-password`) で保護します。保存先は別テーブルです。
- 旧バイナリはこの migration を知らないため、適用後は起動に失敗します。戻す場合は forward fix とし、テーブルを DROP しません (使い捨て DB の複製で確認してください)。

## 3. 起動時の provisioning

`server` は migration、容量の決定、master key 版の初期化と最初の観測 (O1) の後、Profile 鍵の provisioning (W3) より前、worker・listener より前に `EnsureInstanceIdentityUseCase` (W4) を実行します。

1. 1 transaction の中で advisory lock (`pg_advisory_xact_lock`) を取り、**identity も鍵も無いときだけ**生成します。複数プロセスが同時に起動しても identity・active 鍵は一組です。ロックに加えて上記の DB 制約が最後の砦で、衝突した側は `Concurrency` エラーになり何も置き換えません。
2. 既にある場合は、次をすべて検査し、1 つでも外れれば**起動を止めます** (何も書き換えません)。
   - 保存済み origin と設定 `PUBLIC_BASE_URL` (正規化後) の一致 (`OriginMismatch`)
   - 鍵 id URI が origin から導いた値と一致 (`KeyIdUriMismatch`)
   - active 鍵がちょうど 1 本 (`NoActiveKey` / `MultipleActiveKeys`。retired・revoked の鍵だけの identity も `NoActiveKey`)、アルゴリズムが RSA-3072 (`UnsupportedAlgorithm`)
   - 秘密鍵が現在の master key password で復号でき (`UndecryptableKey`)、署名用の鍵として parse でき (`UnparsableKey`)、保存済み公開鍵と対になっていること (`KeyPairMismatch`)
   - identity なしで鍵だけがある状態 (`KeysWithoutIdentity`)
3. 復号不能・破損・origin 不一致は「未生成」として扱いません。新しい鍵を作って隠すことはしません。

`PUBLIC_BASE_URL` を変えると、既存の instance identity は起動時に拒否されます。origin の変更は K2 以降の運営判断 (identity の移行) であり、K1 に操作はありません。`https://Emumet.Example:443/` のように、正規化すると同じ origin になる表記違いは不一致ではありません。

master key password (`current`) が読めず、master key 版もまだ登録されていない初回の起動は失敗します。登録済みの版が見えない (password を取り違えた) とき、他の鍵の暗号文が既にあれば identity の生成を保留して起動を続け (`deferred`)、版が見えるようになった時点で生成します (暗号文も見える版もなければ起動を止めます)。instance の鍵が既にあって復号できなければ、その状態を報告して起動を続け、何も再生成せず、版が見えるまで instance での署名を行いません。

## 4. 秘密鍵のメモリ保持

起動時の unlock で、秘密鍵を復号して**一度だけ parse** し、parse 済みの署名ハンドル (`PreparedSigner`) を `UnlockedInstanceSigningKey` に持たせてプロセス内の `InstanceKeyCache` に保持します。PEM そのものは保持しません。署名は `UnlockedInstanceSigningKey::sign` で行い、署名ごとの KDF も PEM の再 parse も走りません。Profile 鍵の署名経路 (`Signer`、署名ごとに parse) は変更していません。

- cache は Profile 鍵と共通の (key id, `revision`) の cache です (TTL 15 分、容量に上限)。署名のたびに、DB の確定状態 (active か、ロック中でないか、復号不能の印が無いか、縮退中でないか) を cache より先に判定します。優先は DB の確定状態 > cache > ファイルです。
- miss は single-flight (並行する呼び出しは 1 回の KDF の結果を共有)。復号は署名用の復号枠 (2) で行い、要求ごとの KDF は走りません。
- TTL 経過後は DB から再 unlock します。そのとき復号に失敗すれば**エラー**で、古い cache を使い続けません。
- 復号は、鍵が暗号化された master key 版が見えるときだけ行います。見えなければ `VersionUnavailable` で DB は変えません。指紋で確かめた版で暗号文が認証に失敗したときだけ `aead` の印を付け、`Undecryptable` にします (`docs/key-operations-runbook.md` の 6 章)。
- parse 済みの鍵は drop 時にゼロ化され (復号した PEM は parse 直後に drop)、`Debug` は `[REDACTED]`。ログ・DTO・ディスクには出しません。
- TTL は、cache の鍵が DB 上の失効の後も残る時間の上限です。保証は「失効の commit の後に始まる判定が、その鍵を返さない」までで、判定の後に完了する署名・送信は保証外です。

delivery worker (S1) は `UnlockInstanceSigningKeyUseCase` から鍵を得て署名します。

## 5. 鍵のライフサイクル (E1) と範囲外

鍵の rotate (通常: 事前公開 → 切替、即時)、旧鍵の公開猶予 (retired の鍵を配列に残す)、一括ローテーション、復号できない鍵の作り直し、master key password の再設定・紛失の宣言は E1 の機能です。操作の手順は `docs/key-operations-runbook.md` を参照してください。公開文書 (`/ap/instance`) の `publicKey` は配列で、active・published・retired の鍵を出します (prepared・revoked は出しません)。

次は E1 にもありません。

- 管理画面・HTTP の入口 (E2)、緊急用の CLI (E7a)、通知の送信 (E2)
- identity の差し替え・origin の移行

## 6. 検証 (CI)

- `application/src/instance_identity/tests.rs`: 並行 provisioning、再起動で不変、秘密情報の非公開、keyId 非再利用・active 1 本のまま複数の公開鍵 (retired の鍵の公開、revoked の鍵の非公開)、parse 済みハンドルの再利用 (KDF・parse が 1 回)、復号不能・破損・origin 不一致で再生成しない、cache (single-flight・TTL・上限)、現 main 相当 DB への migration。
- `server/src/route/activitypub/instance_actor_tests.rs`: `/ap/instance` が本番 root router で匿名・`Application`、`Host` 偽装に影響されない、Profile actor の回帰なし。
- DB を使う試験は `DATABASE_URL` が必要です。未設定のときは skip されます。skip は合格ではありません (CI では DB が用意されます)。
