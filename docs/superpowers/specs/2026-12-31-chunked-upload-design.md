# Upload em pedaços

**Status:** aprovado pelo Vinicius ("faz o upload em pedaços"), 2026-12-31

## Por quê

O Cloudflare do plano gratuito recusa com **413** qualquer requisição acima de
100 MB, antes de ela chegar ao Bifrost. O caso real foi um amigo do Vinicius que
tentou subir um replay de Valorant em mp4 e recebeu a página
"413 Payload Too Large" do Cloudflare. Arquivos maiores precisam chegar em
várias requisições pequenas.

## Objetivos

- Subir arquivos acima de 100 MB atrás do Cloudflare, mantendo login, CSRF e
  cota exatamente como hoje.
- Funcionar com os dois armazenamentos, disco local e S3/R2.
- Barra de progresso do arquivo inteiro. Cada pedaço é tentado de novo até 3
  vezes antes de desistir.

## Fora do escopo

- Retomar um upload depois de recarregar a página ou depois de o servidor
  reiniciar.
- Upload direto do navegador para o R2.
- Mexer no limite `max_upload_size`. Isso é configuração de infra e vale para o
  tamanho total do arquivo.

## Desenho

**Escolha do cliente.** Arquivos até 32 MiB continuam no `POST /api/upload`
atual, sem mudança. Os maiores vão pelo fluxo em pedaços.

**Endpoints novos.** Todos exigem a sessão, como o upload atual. Uma sessão de
upload pertence ao usuário que a criou, e qualquer outro usuário recebe 404.

| Endpoint | O que faz |
|---|---|
| `POST /api/upload/chunked` | Recebe o JSON `{filename, size}`. Confere o tamanho e a cota com o `size` declarado, com as mesmas regras e códigos do upload atual (413/400). Responde `{upload_id, chunk_size}`, com `chunk_size` = 32 MiB. |
| `PUT /api/upload/chunked/{upload_id}/{index}` | Recebe o pedaço em `application/octet-stream`. Os pedaços chegam em ordem, a partir de 0. Mandar de novo o mesmo `index` que acabou de falhar é permitido; um `index` fora de ordem dá 409. Cada pedaço tem no máximo `chunk_size` bytes. O total nunca passa do `size` declarado nem do `max_upload_size`, e passar dá 413 e aborta a sessão. |
| `POST /api/upload/chunked/{upload_id}/complete` | Confere que chegaram exatamente `size` bytes, finaliza o objeto, grava o registro do arquivo e responde `{file_id, download_url}`, como o upload atual. |
| `DELETE /api/upload/chunked/{upload_id}` | Aborta a sessão. |

**Estado no servidor.** As sessões ficam num registro em memória, guardado no
`AppState`. Cada uma tem dono, nome, tamanho declarado, bytes recebidos,
próximo `index` e um "escritor" aberto no armazenamento. O Bifrost roda com
uma réplica só, então isso basta. Se o servidor reiniciar, os uploads em
andamento falham e o usuário manda de novo.

- Uma sessão parada há 1 hora é abortada pela limpeza periódica, que apaga o
  arquivo temporário ou aborta o multipart do S3.
- Cada usuário pode ter no máximo 3 sessões abertas ao mesmo tempo.

**Armazenamento.** O `StorageBackend` ganha um escritor incremental:
`begin_upload(key)`, que devolve um objeto com `write_chunk(Bytes)`,
`finish() -> u64` e `abort()`.

- **S3/R2:** usa o multipart do `object_store`. Cada pedaço de 32 MiB vira
  partes; o mínimo de 5 MiB por parte só não vale para a última.
- **Disco local:** grava em `<chave>.part` e renomeia ao finalizar. Se um pedaço
  falha no meio, o arquivo volta para o tamanho de antes, para que o mesmo
  pedaço possa ser mandado de novo.

**CSRF.** Os caminhos `/api/upload/chunked/...` aceitam
`application/octet-stream` no PUT e JSON nos POSTs. As regras de `Origin` e
`Sec-Fetch-Site` não mudam.

**Cliente** (`src/components/uploader.rs`, o JS do XHR):
- usa o fluxo em pedaços quando o arquivo passa de 32 MiB;
- manda os pedaços em sequência, com progresso somado;
- tenta cada pedaço de novo até 3 vezes, com espera crescente;
- se der erro, chama o `DELETE` e mostra a mensagem.

## Testes

Testes de handler (`tests/handlers.rs`) cobrem:
- o caminho feliz com 3 pedaços, cujo arquivo final é igual ao original;
- `index` fora de ordem → 409;
- passar do tamanho declarado → 413;
- `complete` com bytes faltando → 400;
- sessão de outro usuário → 404;
- sem login → 401;
- o CSRF aceita octet-stream só nesse caminho;
- o reenvio do mesmo pedaço depois de uma falha.

Testes unitários de armazenamento cobrem o escritor incremental do disco local
(`finish`, `abort` e voltar ao tamanho anterior). Os testes atuais continuam
passando.
