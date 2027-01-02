// Explicit allowlist: never send the WebAuthn response, other cookies or headers. The identity
// session cookie is sent because Emumet has to judge the session that submits the change, and the
// flow id ties the call before the change is persisted to the one after it.
function(ctx) {
  method: 'passkey',
  identity_id: ctx.identity.id,
  flow_id: ctx.flow.id,
  session_cookie:
    if std.objectHas(ctx, 'request_cookies') && std.type(ctx.request_cookies) == 'object' &&
       std.objectHas(ctx.request_cookies, 'ory_kratos_session')
    then ctx.request_cookies.ory_kratos_session else null,
}
