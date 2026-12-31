# 2FA no Bifrost: TOTP + passkey, pensado para o 1Password

**Status:** rascunho para aprovação (2026-12-30)

## Intenção

O Bifrost guarda arquivos pessoais atrás de login, e todo link exige conta. Hoje
a conta é protegida só por e-mail e senha. O Vinicius quer um segundo fator e
usa o 1Password, que guarda tanto códigos TOTP quanto passkeys. Por isso o
fluxo tem de funcionar bem com o 1Password: ele deve reconhecer cada campo,
preencher sozinho e salvar a passkey sem passos manuais.

## Objetivos

- **TOTP:** código de 6 dígitos, cadastrado por QR ou por link `otpauth://`.
- **Passkey (WebAuthn):** entra **sozinha**, num toque, sem senha e sem código.
  Ela já vale como os dois fatores (posse e biometria/PIN).
- **Sem passkey:** senha e, se houver TOTP, o código TOTP.
- **Códigos de recuperação:** 10, de uso único.
- **Admin:**
  - liga ou desliga "Exigir 2FA" separadamente para usuários/admins e para convidados;
  - zera o 2FA de um usuário que perdeu o acesso.
- **1Password:**
  - autocomplete correto em todos os campos;
  - passkey sugerida no campo de e-mail (conditional mediation);
  - endpoints `.well-known` que o 1Password consulta.

## Fora do escopo

- SMS ou código por e-mail.
- Conta sem senha. A senha continua existindo; a passkey só a dispensa no login.
- Exigir attestation ou lista de autenticadores permitidos.
- Tokens de upload (a PR 10 foi fechada).

## O que seria fracasso

Coisas que tornariam a feature um fracasso mesmo funcionando:

- Um estado entre senha e código que abra qualquer página ou endpoint
  protegido.
- O admin se trancar para fora ao ligar a obrigação.
- O 1Password não oferecer salvar ou preencher, obrigando a copiar e colar.
- Código TOTP reutilizável dentro da janela de 30 s (replay).

## Restrições

- Dioxus 0.7 fullstack. As server functions ficam em `src/api.rs` e o JS do
  navegador via `eval` só roda em wasm, como no `assets/webrtc.js`.
- O banco é SQLite com SQLCipher. O banco inteiro já é cifrado, então o segredo
  TOTP pode ficar em coluna comum.
- Nunca editar migration aplicada. A próxima é a `0005`.
- O `rp_id` da passkey é o host de `server.base_url` (`bifrost.vinny.dev.br`) e
  a origem é o próprio `base_url`. Em dev, `localhost` funciona em http.
- O guard de CSRF da PR #7 continua valendo para as novas server functions.

## Abordagens

1. **Escolhida pelo Vinicius:** `webauthn-rs` no servidor, `navigator.credentials`
   no cliente e `totp-rs` para o TOTP.
   - `webauthn-rs` é a biblioteca de WebAuthn mais usada em Rust e foi auditada.
   - `totp-rs` gera o QR em PNG ou base64.
2. **Descartada:** verificação de WebAuthn escrita na mão, com CBOR e
   assinaturas. É risco alto em código de segurança para economizar uma
   dependência.
3. **Descartada:** serviço externo de passkey (Hanko, Passage). Tira a
   autossuficiência e manda dado de login para fora.

## Desenho

### Banco (`migrations/0005_two_factor.sql`)

| Tabela | Colunas |
|---|---|
| `user_totp` | `user_id` (PK, FK users ON DELETE CASCADE), `secret` (base32), `confirmed_at` (NULL até confirmar o primeiro código), `last_step` (INTEGER, último passo de 30 s aceito, contra replay) |
| `recovery_codes` | `id`, `user_id` (FK CASCADE), `code_hash` (SHA-256), `used_at` |
| `passkeys` | `id` (credential id em base64url), `user_id` (FK CASCADE), `name`, `passkey_json` (o `Passkey` serializado do webauthn-rs, com contador), `created_at`, `last_used_at` |
| `auth_challenges` | `id` (token aleatório de 256 bits), `user_id` (NULL no login por passkey), `kind` (`mfa`, `enroll`, `step_up`, `passkey_login`, `passkey_register`), `state_json`, `attempts`, `expires_at` |

Duas chaves vão em `server_config`, ambas `"true"`/`"false"` e desligadas por padrão:

- `require_2fa`: vale para os papéis Admin e User;
- `require_2fa_guests`: vale para o papel Guest.

As duas são independentes.

### Login em etapas

Não existe "meia sessão". Entre a senha e o segundo fator há apenas uma linha
em `auth_challenges`. O id dela vai no cookie HttpOnly `bifrost_mfa`
(`SameSite=Strict`, 5 min, `Secure` como o cookie de sessão). Ele não é aceito
por `user_from_headers` nem por `api::guard`.

`login_user(email, password)` passa a retornar um enum:

- `Session` → como hoje, quando o usuário não tem 2FA e a obrigação está
  desligada.
- `NeedSecondFactor` → o usuário tem TOTP. Cria um challenge `mfa` e a tela pede
  o código.
- `NeedEnrollment` → a obrigação está ligada e o usuário não tem nenhum fator.
  Cria um challenge `enroll` que só serve para cadastrar o TOTP ou uma passkey.
  O cadastro concluído emite a sessão.

`verify_second_factor(code)` lê o cookie `bifrost_mfa`:

- Aceita um TOTP de 6 dígitos, com tolerância de ±1 passo e passo maior que
  `last_step`.
- Ou aceita um código de recuperação, marcado como usado.
- No sucesso: apaga o challenge, cria a sessão e limpa o cookie.
- Erros: 5 tentativas erradas apagam o challenge, e cada erro também conta no
  lockout por (e-mail, IP) que já existe.

Um usuário que tem só passkey e digita a senha recebe `NeedSecondFactor` com a
dica "use sua passkey". A senha sozinha nunca basta quando há algum fator
cadastrado.

### Login por passkey

- `passkey_login_start()`:
  - inicia uma autenticação descoberta (`allowCredentials` vazio,
    `userVerification: required`);
  - guarda o estado num challenge `passkey_login` e devolve as opções em JSON.
- `passkey_login_finish(credential_json)`:
  - acha a passkey pelo credential id e verifica a assinatura e a origem;
  - atualiza o contador e `last_used_at` e emite a sessão.
  - Uma passkey sem verificação de usuário é recusada.
- Limite de requisições: o mesmo `login_allowed` por IP que já existe.
- Tela de login:
  - no carregamento, se `PublicKeyCredential.isConditionalMediationAvailable()`,
    chama `navigator.credentials.get({ mediation: "conditional" })`, e o
    1Password oferece a passkey no campo de e-mail;
  - há também um botão "Entrar com passkey".
- O JS fica em `assets/passkey.js`, com helpers de base64url, no mesmo padrão do
  `webrtc.js`.

### Settings → Segurança (todos os usuários)

- **TOTP:**
  - "Ativar" gera o segredo e mostra três coisas:
    - o QR;
    - o link `otpauth://totp/Bifrost:{email}?secret=…&issuer=Bifrost&algorithm=SHA1&digits=6&period=30`, clicável, que abre o 1Password;
    - o segredo em texto.
  - O usuário confirma com um código; só aí `confirmed_at` é preenchido e
    aparecem os 10 códigos de recuperação (uma vez, com o botão "Copiar
    todos").
  - "Desativar" pede um código TOTP válido.
- **Passkeys:** lista com nome, data e último uso, mais "Adicionar passkey" e
  "Remover". O registro exige:
  - `residentKey: required` e `userVerification: required`;
  - `user.name` e `user.displayName` iguais ao e-mail;
  - `rp.name = "Bifrost"`;
  - `excludeCredentials` com as passkeys já salvas.
- **Códigos de recuperação:** "Gerar novos" invalida os anteriores e pede um
  código TOTP ou passkey. Contas só com passkey também recebem códigos, ao
  cadastrar a primeira passkey.
- **Com a obrigação ligada:** remover o último fator é recusado.

### Admin

- Dois toggles: "Exigir 2FA para usuários e admins" (`require_2fa`) e "Exigir 2FA para convidados" (`require_2fa_guests`), cada um valendo para o seu papel. O Guest sempre pode ativar o 2FA por conta própria em Settings → Segurança.
  - Ligar é recusado se o próprio admin não tiver 2FA, para não se trancar
    para fora.
  - Ao ligar, as sessões de quem não tem 2FA são revogadas. No próximo login
    essas pessoas passam pelo cadastro obrigatório.
- Na lista de usuários, "Zerar 2FA" apaga o TOTP, as passkeys e os códigos de
  recuperação daquele usuário e revoga as sessões dele.

### Decisões tomadas na revisão (calls do Claude, corrigíveis)

- **Admin que perdeu tudo:** subcomando `bifrost reset-2fa <email>`, no molde
  do `bifrost backup`. Quem tem shell no servidor já tem confiança total. Ele
  apaga os fatores, revoga as sessões e escreve no log. O "Zerar 2FA" da tela
  não pode ser usado no próprio admin.
- **Reconfirmação (step-up):** as ações sensíveis abaixo pedem um segundo fator
  feito na hora (código TOTP ou passkey), via um challenge `step_up` de 5 min
  ligado à sessão:
  - adicionar passkey, quando já existe algum fator;
  - remover passkey;
  - desativar TOTP;
  - gerar novos códigos de recuperação;
  - ligar ou desligar "Exigir 2FA";
  - "Zerar 2FA" de outro usuário.

  Quem ainda não tem nenhum fator cadastra o primeiro sem step-up.
- **Passkey no challenge `mfa`:** quem digitou a senha pode concluir com a
  passkey ali mesmo, com uma asserção cujo `allowCredentials` contém só as
  passkeys daquele usuário, além do TOTP ou do código de recuperação.
- **Outros hostnames:** a passkey só aparece quando `location.origin` é igual
  ao `base_url`. Em qualquer outro host (IP, Tailscale) a tela mostra apenas
  senha e TOTP, que funcionam em qualquer origem.

### Detalhes para o 1Password

- Login:
  - e-mail com `autocomplete="username webauthn"`;
  - senha com `autocomplete="current-password"`.
- Tela do código:
  - campo `autocomplete="one-time-code"`, `inputmode="numeric"`,
    `pattern="[0-9]*"`, `maxlength=6`;
  - campo oculto `autocomplete="username"` com o e-mail, para o 1Password
    casar o item certo.
- Trocar senha: campo oculto `username`, a senha atual com `current-password`
  e a nova com `new-password`.
- Endpoints `.well-known`:
  - `GET /.well-known/change-password` → 302 para `/settings`;
  - `GET /.well-known/passkey-endpoints` → `{"enroll": "<base_url>/settings", "manage": "<base_url>/settings"}`.
- O mesmo `base_url` no QR, na passkey e nos well-known, para o item do
  1Password ficar ligado ao domínio certo.

### Testes

**Unitários (servidor):**
- TOTP aceita o passo atual e ±1, e recusa replay e código errado;
- o código de recuperação vale uma vez só;
- o challenge expira e é apagado após 5 erros;
- não é possível remover o último fator com a obrigação ligada;
- ligar a obrigação sem 2FA próprio é recusado;
- "Zerar 2FA" revoga as sessões.

**Handlers e server functions:**
- o cookie `bifrost_mfa` não abre `/f/`, `/api/upload` nem as server functions
  protegidas;
- o fluxo senha → código → sessão funciona;
- o fluxo com cadastro obrigatório funciona.

**Passkey:**
- teste de ida e volta com o `webauthn-authenticator-rs` (autenticador de
  software), se compilar sem atrito;
- se não compilar, ida e volta manual no navegador, com o autenticador virtual
  do DevTools.

**E2E:** o Playwright existente continua passando, porque o 2FA é desligado por
padrão.

## Fica para o construtor

- Nomes exatos das funções, a forma do enum de resposta e a organização em
  `src/server/two_factor.rs` e `src/server/passkeys.rs`.
- O layout das telas, seguindo o Tailwind já usado no `settings.rs` e no
  `login.rs`.
