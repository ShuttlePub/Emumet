// The only fields Emumet's courier endpoint takes (docs/auth-mail.md). Never the body, the identity
// or the traits. A template without a code yields `code: null`, which the endpoint refuses.
function(ctx)
  local data =
    if std.objectHas(ctx, 'template_data') && std.type(ctx.template_data) == 'object'
    then ctx.template_data else {};
  local transient =
    if std.objectHas(data, 'transient_payload') && std.type(data.transient_payload) == 'object'
    then data.transient_payload else {};
  local field(object, name) = if std.objectHas(object, name) then object[name] else null;
  {
    template_type: ctx.template_type,
    recipient: ctx.recipient,
    code:
      if ctx.template_type == 'login_code_valid' then field(data, 'login_code')
      else if ctx.template_type == 'registration_code_valid' then field(data, 'registration_code')
      else null,
    request_url: field(data, 'request_url'),
    permit_id:
      if std.isString(field(transient, 'permit_id')) then transient.permit_id else null,
  }
