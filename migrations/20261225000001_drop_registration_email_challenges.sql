-- 登録者のメール所有確認は Kratos の one-time code で行う。登録前 email challenge / proof と、
-- その送信 rate limit の記録を廃止する (送信の上限は Auth mail の permit と BFF が持つ)。
DROP TABLE registration_email_challenges;
DROP TABLE registration_email_send_log;
