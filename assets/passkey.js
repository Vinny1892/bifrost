/**
 * Passkeys (WebAuthn) — browser side, called from Rust via `eval()`.
 *
 *   bifrostPasskeySupported()            — PublicKeyCredential exists and the page
 *                                          is on <html data-base-url>.
 *   bifrostConditionalAvailable()        — passkeys can be offered by autofill.
 *   bifrostCreate(optionsJson)           — registers; returns the credential JSON.
 *   bifrostGet(optionsJson, conditional) — signs in; returns the assertion JSON.
 *   bifrostAbortConditional()            — cancels a pending autofill request.
 *
 * Options and credentials travel as JSON with base64url in place of ArrayBuffer.
 * Extensions results are not sent back: the server does not use them.
 */
(function () {
  // The server forgets a ceremony after 5 min: an autofill request left
  // waiting gives up before that, with `RearmError`, to be started again.
  const REARM_MS = 4 * 60 * 1000;
  let pendingAutofill = null;

  const decode = (text) =>
    Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

  const encode = (buffer) =>
    btoa(String.fromCharCode(...new Uint8Array(buffer)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  const decodeIds = (list) => (list || []).map((c) => ({ ...c, id: decode(c.id) }));

  const toJson = (credential, response) => JSON.stringify({
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    extensions: {},
    response,
  });

  window.bifrostPasskeySupported = async () =>
    !!window.PublicKeyCredential &&
    location.origin === document.documentElement.getAttribute('data-base-url');

  window.bifrostConditionalAvailable = async () =>
    !!(await window.PublicKeyCredential?.isConditionalMediationAvailable?.());

  window.bifrostAbortConditional = () => {
    pendingAutofill?.abort();
    pendingAutofill = null;
  };

  window.bifrostCreate = async (optionsJson) => {
    window.bifrostAbortConditional();
    const { publicKey } = JSON.parse(optionsJson);
    publicKey.challenge = decode(publicKey.challenge);
    publicKey.user.id = decode(publicKey.user.id);
    publicKey.excludeCredentials = decodeIds(publicKey.excludeCredentials);

    const credential = await navigator.credentials.create({ publicKey });
    const r = credential.response;
    return toJson(credential, {
      attestationObject: encode(r.attestationObject),
      clientDataJSON: encode(r.clientDataJSON),
      transports: r.getTransports?.() ?? null,
    });
  };

  window.bifrostGet = async (optionsJson, conditional) => {
    // The browser allows one credential request at a time.
    window.bifrostAbortConditional();
    const options = JSON.parse(optionsJson);
    const { publicKey } = options;
    publicKey.challenge = decode(publicKey.challenge);
    publicKey.allowCredentials = decodeIds(publicKey.allowCredentials);
    // The server asks for conditional mediation; a button wants the dialog.
    delete options.mediation;

    let timer;
    let signal;
    if (conditional) {
      const controller = new AbortController();
      pendingAutofill = controller;
      signal = controller.signal;
      options.mediation = 'conditional';
      options.signal = signal;
      timer = setTimeout(() => {
        const reason = new Error('passkey autofill expired');
        reason.name = 'RearmError';
        controller.abort(reason);
      }, REARM_MS);
    }

    try {
      const credential = await navigator.credentials.get(options);
      const r = credential.response;
      return toJson(credential, {
        authenticatorData: encode(r.authenticatorData),
        clientDataJSON: encode(r.clientDataJSON),
        signature: encode(r.signature),
        userHandle: r.userHandle ? encode(r.userHandle) : null,
      });
    } catch (e) {
      // Extensions that wrap `get` may reject with their own error.
      throw signal?.aborted ? signal.reason : e;
    } finally {
      clearTimeout(timer);
    }
  };
})();
