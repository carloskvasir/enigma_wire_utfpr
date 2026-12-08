package main

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// cenarioPKI agrupa chaves e certificados gerados em memória para os testes unitários.
type cenarioPKI struct {
	caPriv       *rsa.PrivateKey
	caFalsaPriv  *rsa.PrivateKey
	alicePriv    *rsa.PrivateKey
	aliceCert    CertificadoDigital
	bobPriv      *rsa.PrivateKey
	bobCert      CertificadoDigital
	malloryPriv  *rsa.PrivateKey
}

var (
	pkiCompartilhadoOnce sync.Once
	pkiCompartilhado     cenarioPKI
	errPKICompartilhado  error
)

// criarCenarioPKI retorna um cenário PKI reutilizável (somente leitura) para manter
// a suíte de testes rápida sem abrir mão de chaves RSA-2048 reais.
func criarCenarioPKI(t *testing.T) cenarioPKI {
	t.Helper()

	pkiCompartilhadoOnce.Do(func() {
		caPriv, err := gerarParChavesRSA()
		if err != nil {
			errPKICompartilhado = err
			return
		}
		caFalsaPriv, err := gerarParChavesRSA()
		if err != nil {
			errPKICompartilhado = err
			return
		}
		alicePriv, err := gerarParChavesRSA()
		if err != nil {
			errPKICompartilhado = err
			return
		}
		bobPriv, err := gerarParChavesRSA()
		if err != nil {
			errPKICompartilhado = err
			return
		}
		malloryPriv, err := gerarParChavesRSA()
		if err != nil {
			errPKICompartilhado = err
			return
		}

		aliceCert, err := emitirCertificado("Alice", "alice@alunos.utfpr.edu.br", &alicePriv.PublicKey, caPriv)
		if err != nil {
			errPKICompartilhado = err
			return
		}
		bobCert, err := emitirCertificado("Bob", "bob@alunos.utfpr.edu.br", &bobPriv.PublicKey, caPriv)
		if err != nil {
			errPKICompartilhado = err
			return
		}

		pkiCompartilhado = cenarioPKI{
			caPriv:      caPriv,
			caFalsaPriv: caFalsaPriv,
			alicePriv:   alicePriv,
			aliceCert:   aliceCert,
			bobPriv:     bobPriv,
			bobCert:     bobCert,
			malloryPriv: malloryPriv,
		}
	})

	if errPKICompartilhado != nil {
		t.Fatalf("erro ao inicializar cenário PKI para testes: %v", errPKICompartilhado)
	}
	return pkiCompartilhado
}

func TestFluxoValido(t *testing.T) {
	pki := criarCenarioPKI(t)
	mensagemOriginal := "Mensagem confidencial da disciplina SA28S - UTFPR Dois Vizinhos."

	bobPub, err := validarCertificado(pki.bobCert, &pki.caPriv.PublicKey)
	if err != nil {
		t.Fatalf("certificado legítimo de Bob deveria ser válido: %v", err)
	}

	env, err := empacotarMensagem(mensagemOriginal, pki.aliceCert, pki.alicePriv, bobPub)
	if err != nil {
		t.Fatalf("erro ao empacotar mensagem legítima: %v", err)
	}

	res, err := desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
	if err != nil {
		t.Fatalf("desempacotarMensagem deveria ter sucesso no fluxo válido, mas retornou erro: %v", err)
	}

	if res.Mensagem != mensagemOriginal {
		t.Errorf("mensagem decifrada incorreta: obtido %q, esperado %q", res.Mensagem, mensagemOriginal)
	}
	if res.Remetente != "Alice" {
		t.Errorf("remetente incorreto: obtido %q, esperado %q", res.Remetente, "Alice")
	}
	if res.Email != "alice@alunos.utfpr.edu.br" {
		t.Errorf("email incorreto: obtido %q, esperado %q", res.Email, "alice@alunos.utfpr.edu.br")
	}
	if res.EtapaErro != "" {
		t.Errorf("etapa de erro deveria estar vazia no fluxo válido, mas obtido %q", res.EtapaErro)
	}
	if len(res.Etapas) != 5 {
		t.Errorf("número inesperado de etapas de auditoria: obtido %d, esperado 5", len(res.Etapas))
	}
	for _, etapa := range res.Etapas {
		if !etapa.Sucesso {
			t.Errorf("etapa %q deveria estar marcada como sucesso", etapa.Nome)
		}
	}
}

func TestMensagensVariadas(t *testing.T) {
	pki := criarCenarioPKI(t)

	casos := []struct {
		nome     string
		mensagem string
	}{
		{"mensagem_vazia", ""},
		{"acentos_e_unicode", "Olá Bob! Segurança & Auditoria (SA28S) — UTFPR-DV 🔐✅"},
		{"payload_grande", strings.Repeat("EnigmaWireUTFPR-2026-", 500)},
	}

	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			env, err := empacotarMensagem(tc.mensagem, pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
			if err != nil {
				t.Fatalf("erro ao empacotar %s: %v", tc.nome, err)
			}

			res, err := desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
			if err != nil {
				t.Fatalf("erro ao desempacotar %s: %v", tc.nome, err)
			}
			if res.Mensagem != tc.mensagem {
				t.Errorf("mensagem decifrada divergente: tamanho obtido %d, esperado %d", len(res.Mensagem), len(tc.mensagem))
			}
		})
	}
}

func TestUnicidadeChaveENoncePorSessao(t *testing.T) {
	pki := criarCenarioPKI(t)
	mensagem := "Mesma mensagem enviada duas vezes"

	env1, err := empacotarMensagem(mensagem, pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
	if err != nil {
		t.Fatalf("erro ao empacotar primeira mensagem: %v", err)
	}
	env2, err := empacotarMensagem(mensagem, pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
	if err != nil {
		t.Fatalf("erro ao empacotar segunda mensagem: %v", err)
	}

	if env1.HashSHA256 != env2.HashSHA256 {
		t.Errorf("hash SHA-256 deveria ser determinístico para a mesma mensagem")
	}
	if env1.Nonce == env2.Nonce {
		t.Errorf("nonce AES-GCM deveria ser único a cada sessão")
	}
	if env1.ChaveAESEncriptada == env2.ChaveAESEncriptada {
		t.Errorf("chave AES cifrada com RSA-OAEP deveria variar a cada sessão")
	}
	if env1.Ciphertext == env2.Ciphertext {
		t.Errorf("ciphertext AES-GCM deveria variar a cada sessão")
	}
}

func TestAdulteracaoCertificado(t *testing.T) {
	pki := criarCenarioPKI(t)

	certCAFalsa, err := emitirCertificado("Alice", "alice@alunos.utfpr.edu.br", &pki.alicePriv.PublicKey, pki.caFalsaPriv)
	if err != nil {
		t.Fatalf("erro ao emitir certificado por CA falsa: %v", err)
	}
	malloryPubPEM, err := codificarChavePublicaPEM(&pki.malloryPriv.PublicKey)
	if err != nil {
		t.Fatalf("erro ao codificar chave pública de Mallory: %v", err)
	}

	casos := []struct {
		nome   string
		mutar  func(env *EnvelopeSeguro)
	}{
		{
			nome: "subject_adulterado",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente.Subject = "Mallory (Atacante)"
			},
		},
		{
			nome: "email_adulterado",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente.Email = "mallory@evil.example"
			},
		},
		{
			nome: "chave_publica_substituida",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente.PublicKeyPEM = string(malloryPubPEM)
			},
		},
		{
			nome: "assinatura_ca_corrompida",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente.CASignature = corromperBase64(env.CertificadoRemetente.CASignature)
			},
		},
		{
			nome: "assinatura_ca_base64_invalido",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente.CASignature = "!!!base64-invalido!!!"
			},
		},
		{
			nome: "emitido_por_ca_nao_confiavel",
			mutar: func(env *EnvelopeSeguro) {
				env.CertificadoRemetente = certCAFalsa
			},
		},
	}

	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			env, err := empacotarMensagem("Teste MITM certificado", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
			if err != nil {
				t.Fatalf("erro ao empacotar mensagem: %v", err)
			}
			tc.mutar(&env)

			res, err := desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
			if !errors.Is(err, ErrCertificadoInvalido) {
				t.Fatalf("esperado erro %v, mas obtido: %v", ErrCertificadoInvalido, err)
			}
			if res.EtapaErro == "" || len(res.Etapas) != 1 || res.Etapas[0].Sucesso {
				t.Errorf("trilha de auditoria inconsistente para falha na etapa 1: %+v", res)
			}
		})
	}
}

func TestCertificadoExpiradoEValidadeTemporal(t *testing.T) {
	pki := criarCenarioPKI(t)

	casos := []struct {
		nome  string
		mutar func(cert *CertificadoDigital)
	}{
		{
			nome: "expirado",
			mutar: func(cert *CertificadoDigital) {
				cert.ValidUntil = time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
			},
		},
		{
			nome: "ainda_nao_valido",
			mutar: func(cert *CertificadoDigital) {
				cert.ValidFrom = time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
			},
		},
		{
			nome: "valid_from_malformado",
			mutar: func(cert *CertificadoDigital) {
				cert.ValidFrom = "data-invalida"
			},
		},
		{
			nome: "valid_until_malformado",
			mutar: func(cert *CertificadoDigital) {
				cert.ValidUntil = "data-invalida"
			},
		},
	}

	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			cert := pki.aliceCert
			tc.mutar(&cert)

			_, err := validarCertificado(cert, &pki.caPriv.PublicKey)
			if !errors.Is(err, ErrCertificadoInvalido) {
				t.Fatalf("esperado erro %v para %s, mas obtido: %v", ErrCertificadoInvalido, tc.nome, err)
			}
		})
	}
}

func TestAdulteracaoChaveAES(t *testing.T) {
	pki := criarCenarioPKI(t)

	t.Run("chave_aes_corrompida", func(t *testing.T) {
		env, err := empacotarMensagem("Teste chave AES", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.ChaveAESEncriptada = corromperBase64(env.ChaveAESEncriptada)

		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
		if !errors.Is(err, ErrChaveAESInvalida) {
			t.Fatalf("esperado erro %v, mas obtido: %v", ErrChaveAESInvalida, err)
		}
	})

	t.Run("chave_aes_base64_invalido", func(t *testing.T) {
		env, err := empacotarMensagem("Teste chave AES base64", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.ChaveAESEncriptada = "***invalido***"

		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
		if !errors.Is(err, ErrChaveAESInvalida) {
			t.Fatalf("esperado erro %v, mas obtido: %v", ErrChaveAESInvalida, err)
		}
	})

	t.Run("chave_privada_destinatario_errada", func(t *testing.T) {
		env, err := empacotarMensagem("Somente para Bob", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}

		// Mallory tenta decifrar uma mensagem destinada a Bob.
		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.malloryPriv)
		if !errors.Is(err, ErrChaveAESInvalida) {
			t.Fatalf("esperado erro %v ao usar chave privada errada, mas obtido: %v", ErrChaveAESInvalida, err)
		}
	})
}

func TestAdulteracaoCiphertext(t *testing.T) {
	pki := criarCenarioPKI(t)

	casos := []struct {
		nome  string
		mutar func(env *EnvelopeSeguro)
	}{
		{
			nome: "ciphertext_corrompido",
			mutar: func(env *EnvelopeSeguro) {
				env.Ciphertext = corromperBase64(env.Ciphertext)
			},
		},
		{
			nome: "ciphertext_base64_invalido",
			mutar: func(env *EnvelopeSeguro) {
				env.Ciphertext = "###base64-invalido###"
			},
		},
		{
			nome: "nonce_corrompido",
			mutar: func(env *EnvelopeSeguro) {
				env.Nonce = corromperBase64(env.Nonce)
			},
		},
		{
			nome: "nonce_tamanho_invalido",
			mutar: func(env *EnvelopeSeguro) {
				env.Nonce = base64.StdEncoding.EncodeToString([]byte("curto"))
			},
		},
		{
			nome: "nonce_base64_invalido",
			mutar: func(env *EnvelopeSeguro) {
				env.Nonce = "###nonce-invalido###"
			},
		},
	}

	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			env, err := empacotarMensagem("Teste MITM ciphertext AES", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
			if err != nil {
				t.Fatalf("erro ao empacotar mensagem: %v", err)
			}
			tc.mutar(&env)

			_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
			if !errors.Is(err, ErrIntegridadeAES) {
				t.Fatalf("esperado erro %v, mas obtido: %v", ErrIntegridadeAES, err)
			}
		})
	}
}

func TestAdulteracaoHashSHA256(t *testing.T) {
	pki := criarCenarioPKI(t)

	casos := []struct {
		nome string
		hash string
	}{
		{"hash_divergente", strings.Repeat("00", 32)},
		{"hash_hex_malformado", "nao-e-hexadecimal"},
	}

	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			env, err := empacotarMensagem("Teste hash SHA-256", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
			if err != nil {
				t.Fatalf("erro ao empacotar mensagem: %v", err)
			}
			env.HashSHA256 = tc.hash

			_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
			if !errors.Is(err, ErrIntegridadeHash) {
				t.Fatalf("esperado erro %v, mas obtido: %v", ErrIntegridadeHash, err)
			}
		})
	}
}

func TestAdulteracaoAssinatura(t *testing.T) {
	pki := criarCenarioPKI(t)

	t.Run("assinatura_corrompida", func(t *testing.T) {
		env, err := empacotarMensagem("Teste MITM assinatura", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.AssinaturaDigital = corromperBase64(env.AssinaturaDigital)

		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
		if !errors.Is(err, ErrAssinaturaInvalida) {
			t.Fatalf("esperado erro %v, mas obtido: %v", ErrAssinaturaInvalida, err)
		}
	})

	t.Run("assinatura_base64_invalido", func(t *testing.T) {
		env, err := empacotarMensagem("Teste MITM assinatura base64", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.AssinaturaDigital = "!!!assinatura-invalida!!!"

		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
		if !errors.Is(err, ErrAssinaturaInvalida) {
			t.Fatalf("esperado erro %v, mas obtido: %v", ErrAssinaturaInvalida, err)
		}
	})

	t.Run("assinado_por_chave_errada", func(t *testing.T) {
		// Mallory envia o certificado legítimo de Alice, mas assina com a própria chave privada.
		env, err := empacotarMensagem("Tentativa de falsificação", pki.aliceCert, pki.malloryPriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}

		_, err = desempacotarMensagem(env, &pki.caPriv.PublicKey, pki.bobPriv)
		if !errors.Is(err, ErrAssinaturaInvalida) {
			t.Fatalf("esperado erro %v para assinatura de outra chave, mas obtido: %v", ErrAssinaturaInvalida, err)
		}
	})
}

func TestPersistenciaPEMECertificado(t *testing.T) {
	pki := criarCenarioPKI(t)
	dir := t.TempDir()

	// Chave privada (PEM PKCS#1 + permissão 0600)
	caminhoPriv := filepath.Join(dir, "priv.pem")
	if err := salvarChavePrivada(caminhoPriv, pki.alicePriv); err != nil {
		t.Fatalf("erro ao salvar chave privada: %v", err)
	}
	info, err := os.Stat(caminhoPriv)
	if err != nil {
		t.Fatalf("erro ao inspecionar arquivo de chave privada: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("permissão da chave privada incorreta: obtido %o, esperado 0600", perm)
		}
	}
	privCarregada, err := carregarChavePrivada(caminhoPriv)
	if err != nil {
		t.Fatalf("erro ao carregar chave privada: %v", err)
	}
	if privCarregada.N.Cmp(pki.alicePriv.N) != 0 {
		t.Errorf("chave privada carregada difere da original")
	}

	// Chave pública (PEM PKIX)
	caminhoPub := filepath.Join(dir, "pub.pem")
	if err := salvarChavePublica(caminhoPub, &pki.caPriv.PublicKey); err != nil {
		t.Fatalf("erro ao salvar chave pública: %v", err)
	}
	pubCarregada, err := carregarChavePublica(caminhoPub)
	if err != nil {
		t.Fatalf("erro ao carregar chave pública: %v", err)
	}
	if pubCarregada.N.Cmp(pki.caPriv.PublicKey.N) != 0 {
		t.Errorf("chave pública carregada difere da original")
	}

	// Certificado JSON
	caminhoCert := filepath.Join(dir, "cert.json")
	if err := salvarCertificado(caminhoCert, pki.aliceCert); err != nil {
		t.Fatalf("erro ao salvar certificado: %v", err)
	}
	certCarregado, err := carregarCertificado(caminhoCert)
	if err != nil {
		t.Fatalf("erro ao carregar certificado: %v", err)
	}
	if certCarregado != pki.aliceCert {
		t.Errorf("certificado carregado difere do original")
	}

	// Erros de decodificação PEM
	if _, err := decodificarChavePrivadaPEM([]byte("conteudo invalido")); err == nil {
		t.Errorf("esperado erro ao decodificar chave privada PEM inválida")
	}
	if _, err := decodificarChavePublicaPEM([]byte("conteudo invalido")); err == nil {
		t.Errorf("esperado erro ao decodificar chave pública PEM inválida")
	}
}
