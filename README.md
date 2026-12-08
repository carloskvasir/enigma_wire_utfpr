# Enigma Wire UTFPR (`enigma_wire_utfpr`)

Aplicação CLI em **Go (biblioteca padrão — zero dependências externas)** desenvolvida para a disciplina **SA28S - Segurança e Auditoria em Sistemas (UTFPR - Campus Dois Vizinhos)**.

O projeto simula a comunicação criptografada de ponta a ponta entre **Alice** (remetente) e **Bob** (destinatário) via `HTTP/JSON`, com auditoria visual passo a passo no terminal e cenários interativos de ataques *Man-in-the-Middle* (MITM).

---

## Fluxo Criptográfico

| Pilar de Segurança | Algoritmo / Mecanismo | Papel no Protocolo |
|---|---|---|
| **Identidade (PKI)** | Certificado Digital JSON assinado pela CA Raiz (`RSA-PSS`) | Garante que a chave pública pertence legitimamente a Alice ou Bob |
| **Integridade Explícita** | `SHA-256` (`crypto/sha256`) | Gera resumo criptográfico da mensagem original, recalculado e comparado por Bob |
| **Autenticidade & Não-Repúdio** | Assinatura Digital `RSA-PSS + SHA-256` | Alice assina o hash da mensagem com sua chave privada; Bob verifica com a chave pública certificada |
| **Confidencialidade & Integridade** | `AES-256-GCM` com chave de sessão aleatória (32 bytes) e nonce único | Cifra o conteúdo da mensagem e gera tag de autenticação contra adulteração |
| **Troca Segura de Chave** | `RSA-2048 OAEP (SHA-256)` | Protege a chave simétrica AES-256 durante o trânsito usando a chave pública de Bob |

> 📖 Explicação detalhada de cada técnica, com diagramas do fluxo: [**FUNDAMENTACAO.md**](FUNDAMENTACAO.md)

---

## Estrutura de Arquivos

- `go.mod` — Definição do módulo Go (`enigma_wire_utfpr`), apenas stdlib.
- `crypto.go` — Primitivos RSA/AES/SHA-256, emissão/validação de certificados JSON, `empacotarMensagem` e `desempacotarMensagem`.
- `setup.go` — Comando `setup`: inicializa a CA Raiz e gera as chaves e certificados JSON em `./pki/`.
- `ui.go` — Formatação ANSI para terminal (cores, caixas Unicode, badges `✔` e `✖`).
- `main.go` — CLI com os modos `setup`, `bob` (servidor HTTP `:8080`) e `alice` (cliente interativo com simulações MITM).
- `crypto_test.go` — Testes unitários cobrindo o fluxo legítimo, unicidade de sessão, persistência PEM/JSON e todos os cenários de adulteração.
- `main_test.go` — Testes de integração HTTP do servidor Bob (`httptest`), execução do `setup` em disco e funções auxiliares.

---

## Como Executar (Dois Terminais)

### 1. Inicializar a PKI (CA Raiz, chaves e certificados)
```bash
go run . setup
```
Serão gerados em `./pki/`:
- `./pki/ca_pub.pem` — Chave pública da CA Raiz
- `./pki/alice_priv.pem` e `./pki/alice_cert.json` — Chave privada e certificado JSON de Alice
- `./pki/bob_priv.pem` e `./pki/bob_cert.json` — Chave privada e certificado JSON de Bob

### 2. Terminal 1 — Iniciar o servidor receptor (Bob)
```bash
go run . bob
```
Bob ficará escutando em `POST http://localhost:8080/mensagem`, exibindo no terminal o resultado de cada uma das 5 etapas de auditoria criptográfica.

### 3. Terminal 2 — Iniciar o cliente interativo (Alice)
```bash
go run . alice
```
Use o menu numérico para testar ao vivo:
- **`[1]` Envio legítimo** → Bob exibe todos os checks verdes (`✔`), imprime a mensagem decifrada e responde `HTTP 200 OK`.
- **`[2]` MITM: Certificado digital adulterado** → Rejeitado (`HTTP 403`) na validação da assinatura da CA.
- **`[3]` MITM: Assinatura digital adulterada** → Rejeitado (`HTTP 403`) na verificação de autenticidade (`RSA-PSS`).
- **`[4]` MITM: Ciphertext AES adulterado** → Rejeitado (`HTTP 403`) na verificação de integridade (`AES-256-GCM`).

---

## Demonstração

| Cliente Seguro — Alice (`go run . alice`) | Servidor Receptor — Bob (`go run . bob`) |
| :---: | :---: |
| ![Terminal de Alice enviando mensagem criptografada](prints/alice.png) | ![Terminal de Bob auditando e decifrando a mensagem](prints/bob.png) |

---

## Executar Testes Automatizados

```bash
go test -v -race -cover ./...
```

---

## Autor

**Carlos Kvasir**  
UTFPR — Campus Dois Vizinhos (`SA28S - Segurança e Auditoria em Sistemas`)

- **LinkedIn:** [linkedin.com/in/carloskvasir](https://www.linkedin.com/in/carloskvasir)
- **GitHub:** [github.com/carloskvasir](https://github.com/carloskvasir)
