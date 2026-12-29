-- 登録の送信を通した送信元 (E5)。直近 1 時間の件数の判定に使い、2 時間を過ぎた行は掃除で消す。
-- source_hash は BFF が作る不透明な値で、送信元の IP は置かない。契約の正本は docs/auth-assurance.md。

CREATE TABLE auth_registration_sources (
    source_hash TEXT NOT NULL,
    passed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX auth_registration_sources_source_idx
    ON auth_registration_sources (source_hash, passed_at);
CREATE INDEX auth_registration_sources_passed_idx ON auth_registration_sources (passed_at);
