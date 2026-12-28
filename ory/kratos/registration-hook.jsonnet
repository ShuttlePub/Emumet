// Explicit allowlist: never send codes, credentials, cookies, session tokens, or arbitrary headers.
// registration-hook-passkey.jsonnet differs only in `method`.
function(ctx)
  local method = 'code';
  local transient =
    if std.objectHas(ctx.flow, 'transient_payload') &&
       std.type(ctx.flow.transient_payload) == 'object'
    then ctx.flow.transient_payload else {};
  local email = ctx.identity.traits.email;
  local addresses =
    if std.objectHas(ctx.identity, 'verifiable_addresses') &&
       std.type(ctx.identity.verifiable_addresses) == 'array'
    then ctx.identity.verifiable_addresses else [];
  local proven = [
    address
    for address in addresses
    if std.objectHas(address, 'value') &&
       std.asciiLower(address.value) == std.asciiLower(email) &&
       std.objectHas(address, 'verified') && address.verified == true &&
       std.objectHas(address, 'via') && address.via == 'email' &&
       std.objectHas(address, 'status') && address.status == 'completed'
  ];
  {
    flow_id: ctx.flow.id,
    flow_type: ctx.flow.type,
    method: method,
    email: email,
    email_verified: std.length(proven) > 0,
    bot_token:
      if std.objectHas(transient, 'bot_token') then transient.bot_token else null,
    registration_probe_id:
      if std.objectHas(transient, 'registration_probe_id') then transient.registration_probe_id else null,
  }
