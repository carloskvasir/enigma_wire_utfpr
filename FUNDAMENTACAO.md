# Fundamentação Teórica

Este documento explica **por que** cada técnica criptográfica foi usada no `enigma_wire_utfpr` e **onde** ela aparece no código.

A ideia central: **nenhuma técnica sozinha resolve tudo**. Cada uma responde a uma pergunta diferente, e só a combinação garante a comunicação segura entre Alice e Bob.

| Técnica | Pergunta que responde | Propriedade garantida |
| --- | --- | --- |
| **SHA-256** | A mensagem foi alterada? | Integridade |
| **AES-256-GCM** | Alguém no meio do caminho consegue ler? | Confidencialidade |
| **RSA-2048 OAEP** | Como entregar a chave AES com segurança? | Troca segura de chave |
| **Assinatura RSA-PSS** | Foi mesmo a Alice quem enviou? | Autenticidade e não repúdio |
| **Certificado digital** | Essa chave pública é mesmo da Alice? | Identidade |

---

## 1. Hash — SHA-256

### O que é
Uma função hash transforma uma entrada de **qualquer tamanho** em um resumo de **tamanho fixo** (256 bits, no SHA-256). Ela tem três propriedades importantes:

- **Determinística:** a mesma mensagem sempre gera o mesmo hash.
- **Efeito avalanche:** mudar um único bit da entrada muda completamente o hash.
- **Sentido único:** a partir do hash, não dá para recuperar a mensagem.

```
"Olá Bob"  → 9f2c...e41a
"Olá Bob!" → 3b7d...0c92   (um caractere a mais, hash totalmente diferente)
```

### Por que usar
Para **detectar alteração**. Alice envia o hash junto com a mensagem; Bob recalcula o hash do que recebeu e compara. Se forem diferentes, a mensagem foi alterada.

> **Atenção:** o hash sozinho não basta. Um atacante poderia alterar a mensagem **e** recalcular o hash. Por isso o hash é **assinado** (seção 4).

### No código
- Alice calcula: `sha256.Sum256([]byte(mensagem))` — [`crypto.go:298`](crypto.go#L298)
- Bob recalcula e compara em tempo constante com `subtle.ConstantTimeCompare` — etapa 4 de [`desempacotarMensagem`](crypto.go#L353)

---

## 2. Criptografia Simétrica — AES-256-GCM

### O que é
Na criptografia simétrica, **a mesma chave cifra e decifra**. O AES (Advanced Encryption Standard) é o padrão mundial; aqui usamos chave de **256 bits (32 bytes)**.

```
mensagem  ──[ AES + chave K ]──▶  texto cifrado  ──[ AES + chave K ]──▶  mensagem
```

### Por que o modo GCM
O AES cifra blocos de 16 bytes; o **modo de operação** define como encadear esses blocos. O **GCM (Galois/Counter Mode)** é um modo de **cifragem autenticada**: além de cifrar, ele gera uma **tag de autenticação**. Se um único bit do texto cifrado for alterado, a tag não confere e a decifragem é recusada.

Ou seja, o GCM garante **confidencialidade e integridade ao mesmo tempo**.

### O nonce
O GCM exige um **nonce** (*number used once*) de 12 bytes. Ele **nunca pode se repetir** com a mesma chave: reutilizar um nonce permite recuperar informações das mensagens. No projeto, **cada mensagem gera uma chave AES nova e um nonce novo**.

### Vantagem e problema
- **Vantagem:** é muito rápido e cifra mensagens de qualquer tamanho.
- **Problema:** como a Alice entrega a chave AES ao Bob **sem que ninguém a veja**? Se a chave for enviada em claro, qualquer interceptador decifra tudo.

### No código
- Gera chave de 32 bytes e nonce aleatórios com `crypto/rand` — [`crypto.go:307`](crypto.go#L307)
- Cifra com `gcm.Seal(...)` — [`crypto.go:329`](crypto.go#L329)
- Bob decifra com `gcm.Open(...)`, que verifica a tag — etapa 3 de [`desempacotarMensagem`](crypto.go#L353)

---

## 3. Criptografia Assimétrica — RSA-2048 OAEP

### O que é
Na criptografia assimétrica, cada pessoa tem **um par de chaves**:

- **Chave pública:** pode ser divulgada para qualquer um.
- **Chave privada:** fica apenas com o dono, nunca é compartilhada.

O que uma chave cifra, só a outra decifra.

```
cifrar com a PÚBLICA do Bob  ──▶  só a PRIVADA do Bob decifra
```

### Por que usar
Para **resolver o problema da troca de chave do AES**. Alice cifra a chave AES com a **chave pública do Bob**; somente o Bob, com a **chave privada** dele, consegue recuperá-la.

### Por que não cifrar a mensagem inteira com RSA?
- O RSA é **muito mais lento** que o AES.
- O RSA-2048 com OAEP só cifra **até cerca de 190 bytes** por operação.

### Criptografia híbrida
Por isso o sistema combina os dois:

| | AES | RSA |
| --- | --- | --- |
| Protege | a **mensagem** | a **chave AES** |
| Velocidade | rápido | lento |
| Tamanho | qualquer | poucos bytes |

É o mesmo princípio usado pelo HTTPS (TLS) e pelo PGP.

### Por que OAEP
O RSA "puro" (*textbook RSA*) é determinístico: a mesma entrada gera sempre a mesma saída, o que abre espaço para ataques. O **OAEP** (*Optimal Asymmetric Encryption Padding*) adiciona aleatoriedade antes de cifrar.

### No código
- Alice cifra: `rsa.EncryptOAEP(sha256.New(), rand.Reader, pubDestinatario, chaveAES, nil)` — [`crypto.go:332`](crypto.go#L332)
- Bob decifra: `rsa.DecryptOAEP(...)` com a chave privada dele — etapa 2 de [`desempacotarMensagem`](crypto.go#L353)

---

## 4. Assinatura Digital — RSA-PSS + SHA-256

### O que é
A assinatura digital usa o par de chaves **ao contrário** da cifragem:

- **Assinar** = usar a **chave privada** do remetente.
- **Verificar** = usar a **chave pública** do remetente.

```
Alice: hash da mensagem ──[ assina com a PRIVADA da Alice ]──▶ assinatura
Bob:   assinatura       ──[ verifica com a PÚBLICA da Alice ]──▶ válida / inválida
```

### Por que usar
- **Autenticidade:** só quem tem a chave privada da Alice consegue gerar uma assinatura que a chave pública dela valide. Então a mensagem veio da Alice.
- **Integridade:** a assinatura é feita sobre o hash. Se a mensagem mudar, o hash muda e a assinatura deixa de valer.
- **Não repúdio:** a Alice não pode negar depois que enviou a mensagem.

### Por que assinar o hash e não a mensagem
O hash tem tamanho fixo e pequeno (32 bytes), então a assinatura é rápida, independentemente do tamanho da mensagem.

### Por que PSS
Assim como o OAEP na cifragem, o **PSS** (*Probabilistic Signature Scheme*) adiciona aleatoriedade à assinatura e é o esquema recomendado atualmente para RSA.

### No código
- Alice assina: `rsa.SignPSS(rand.Reader, privRemetente, crypto.SHA256, hashMsg[:], nil)` — [`crypto.go:301`](crypto.go#L301)
- Bob verifica: `rsa.VerifyPSS(pubRemetente, ...)` — etapa 5 de [`desempacotarMensagem`](crypto.go#L353)

---

## 5. Certificado Digital (simulado em JSON)

### O problema que ele resolve
A assinatura prova que a mensagem foi assinada com **uma** chave privada. Mas como Bob sabe que a chave pública que recebeu é **mesmo da Alice**, e não de um atacante dizendo "eu sou a Alice"?

### O que é
Um certificado é um documento que diz **"esta chave pública pertence a esta pessoa"**, assinado por uma **Autoridade Certificadora (CA)** em quem todos confiam.

```json
{
  "version": "1.0",
  "issuer": "UTFPR-DV Root CA (SA28S)",
  "subject": "Alice",
  "email": "alice@kvasir.dev",
  "valid_from": "2026-12-08T08:26:39Z",
  "valid_until": "2027-12-08T08:26:39Z",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "ca_signature": "dQiT3qpoPF+3aQTInaHN..."
}
```

| Campo | Significado |
| --- | --- |
| `version` | Versão do formato do certificado |
| `issuer` | Quem emitiu (a CA) |
| `subject` / `email` | Quem é o titular |
| `valid_from` / `valid_until` | Período de validade |
| `public_key_pem` | A chave pública do titular |
| `ca_signature` | Assinatura da CA sobre **todos os campos acima** |

### Como a validação funciona
1. Bob confere se a data atual está entre `valid_from` e `valid_until`.
2. Bob monta o JSON com todos os campos **exceto** `ca_signature` e calcula o SHA-256.
3. Bob verifica `ca_signature` com a **chave pública da CA** (`pki/ca_pub.pem`), que ele já conhece e confia.
4. Se tudo confere, Bob passa a confiar em `public_key_pem` como chave da Alice.

Se um atacante alterar **qualquer campo** (por exemplo, trocar `subject` para "Mallory"), o hash muda e a assinatura da CA deixa de conferir.

### No código
- Emissão pela CA: [`emitirCertificado`](crypto.go#L211)
- Validação: [`validarCertificado`](crypto.go#L246)
- Geração da CA e dos certificados: [`setup.go`](setup.go)

---

## 6. O fluxo completo

### Alice monta o envelope — [`empacotarMensagem`](crypto.go#L291)

```mermaid
flowchart LR
    M[Mensagem] --> H[SHA-256]
    H --> S["Assinatura RSA-PSS<br/>(privada da Alice)"]
    M --> A["AES-256-GCM<br/>(chave K + nonce)"]
    K[Chave K aleatória] --> A
    K --> R["RSA-OAEP<br/>(pública do Bob)"]
    H --> E[[EnvelopeSeguro]]
    S --> E
    A --> E
    R --> E
    C[Certificado da Alice] --> E
```

O envelope que trafega pela rede (JSON via `POST /mensagem`):

| Campo | Conteúdo |
| --- | --- |
| `certificado_remetente` | Certificado JSON da Alice |
| `chave_aes_encriptada` | Chave K cifrada com RSA-OAEP |
| `nonce` | Nonce de 12 bytes do GCM |
| `ciphertext` | Mensagem cifrada com AES-256-GCM (com tag) |
| `hash_sha256` | SHA-256 da mensagem original |
| `assinatura_digital` | Assinatura RSA-PSS do hash |

### Bob audita o envelope — [`desempacotarMensagem`](crypto.go#L353)

A **ordem** das etapas importa: Bob só confia na chave pública da Alice **depois** de validar o certificado.

```mermaid
flowchart TD
    E[[Envelope recebido]] --> V1{"1. Certificado<br/>válido pela CA?"}
    V1 -- sim --> V2{"2. Decifra chave K<br/>com privada do Bob?"}
    V2 -- sim --> V3{"3. AES-GCM decifra<br/>e tag confere?"}
    V3 -- sim --> V4{"4. SHA-256<br/>confere?"}
    V4 -- sim --> V5{"5. Assinatura válida<br/>com pública da Alice?"}
    V5 -- sim --> OK["HTTP 200<br/>mensagem exibida"]
    V1 -- não --> X["HTTP 403<br/>rejeitada"]
    V2 -- não --> X
    V3 -- não --> X
    V4 -- não --> X
    V5 -- não --> X
```

---

## 7. Ataques simulados e qual camada os barra

| Opção | O atacante (MITM) altera | Etapa que falha | Camada que protegeu |
| --- | --- | --- | --- |
| `[1]` | nada | — (HTTP 200) | todas aprovadas |
| `[2]` | `subject` do certificado → "Mallory" | 1. Certificado | Assinatura da CA |
| `[3]` | bits da assinatura digital | 5. Assinatura | RSA-PSS |
| `[4]` | bits do texto cifrado | 3. AES-GCM | Tag de autenticação do GCM |

Observações para a apresentação:

- **Opção `[3]`:** as etapas 1 a 4 passam — o certificado é válido, a mensagem decifra e o hash confere. Mesmo assim, a mensagem é rejeitada. **Integridade não é autenticidade.**
- **Opção `[4]`:** o GCM detecta a alteração antes mesmo de chegar ao SHA-256. O hash funciona como uma segunda barreira, explícita.

---

## 8. Limitações conhecidas

O projeto é uma simulação didática. Em um sistema real, seria preciso tratar:

- **Ataque simulado no cliente:** a adulteração acontece dentro do cliente da Alice, antes do envio, e não em um proxy real.
- **CA local:** não há revogação de certificados (CRL/OCSP) nem cadeia de CAs intermediárias.
- **Hash em claro:** o hash trafega aberto no envelope. Para mensagens curtas e previsíveis, um atacante poderia testar candidatos até achar o mesmo hash. O ideal seria colocá-lo dentro do conteúdo cifrado.
- **Replay:** o mesmo envelope reenviado seria aceito de novo. Um timestamp ou contador na mensagem resolveria.
- **Transporte sem TLS:** a confidencialidade vem da camada de aplicação, não do canal HTTP.

---

## Resumo

| Propriedade | Garantida por |
| --- | --- |
| Confidencialidade | AES-256-GCM + RSA-2048 OAEP |
| Integridade | SHA-256 + tag do GCM |
| Autenticidade | Assinatura RSA-PSS |
| Identidade | Certificado digital assinado pela CA |
