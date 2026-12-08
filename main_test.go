package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestServidorBobHTTP(t *testing.T) {
	pki := criarCenarioPKI(t)
	srv := httptest.NewServer(novoHandlerBob(&pki.caPriv.PublicKey, pki.bobPriv))
	defer srv.Close()

	enviar := func(t *testing.T, env EnvelopeSeguro) (*http.Response, respostaServidor) {
		t.Helper()
		corpo, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("erro ao serializar envelope: %v", err)
		}
		resp, err := srv.Client().Post(srv.URL+"/mensagem", "application/json", bytes.NewReader(corpo))
		if err != nil {
			t.Fatalf("erro na requisição HTTP para Bob: %v", err)
		}
		defer resp.Body.Close()

		var payload respostaServidor
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatalf("erro ao decodificar resposta JSON de Bob: %v", err)
		}
		return resp, payload
	}

	t.Run("envio_legitimo_http_200", func(t *testing.T) {
		env, err := empacotarMensagem("Transferência autorizada: R$ 1.500,00.", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}

		resp, payload := enviar(t, env)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("esperado HTTP 200, obtido %d (%+v)", resp.StatusCode, payload)
		}
		if payload.Status != "aceito" {
			t.Errorf("esperado status 'aceito', obtido %q", payload.Status)
		}
	})

	t.Run("mitm_certificado_adulterado_http_403", func(t *testing.T) {
		env, err := empacotarMensagem("Ataque MITM no certificado", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.CertificadoRemetente.Subject = "Mallory (Atacante)"

		resp, payload := enviar(t, env)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("esperado HTTP 403, obtido %d (%+v)", resp.StatusCode, payload)
		}
		if payload.Status != "rejeitado" {
			t.Errorf("esperado status 'rejeitado', obtido %q", payload.Status)
		}
		if !strings.Contains(payload.Etapa, "Certificado Digital") {
			t.Errorf("etapa de erro inesperada: %q", payload.Etapa)
		}
	})

	t.Run("mitm_assinatura_adulterada_http_403", func(t *testing.T) {
		env, err := empacotarMensagem("Ataque MITM na assinatura", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.AssinaturaDigital = corromperBase64(env.AssinaturaDigital)

		resp, payload := enviar(t, env)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("esperado HTTP 403, obtido %d (%+v)", resp.StatusCode, payload)
		}
		if payload.Status != "rejeitado" {
			t.Errorf("esperado status 'rejeitado', obtido %q", payload.Status)
		}
		if !strings.Contains(payload.Etapa, "Assinatura Digital") {
			t.Errorf("etapa de erro inesperada: %q", payload.Etapa)
		}
	})

	t.Run("mitm_ciphertext_adulterado_http_403", func(t *testing.T) {
		env, err := empacotarMensagem("Ataque MITM no ciphertext", pki.aliceCert, pki.alicePriv, &pki.bobPriv.PublicKey)
		if err != nil {
			t.Fatalf("erro ao empacotar mensagem: %v", err)
		}
		env.Ciphertext = corromperBase64(env.Ciphertext)

		resp, payload := enviar(t, env)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("esperado HTTP 403, obtido %d (%+v)", resp.StatusCode, payload)
		}
		if payload.Status != "rejeitado" {
			t.Errorf("esperado status 'rejeitado', obtido %q", payload.Status)
		}
		if !strings.Contains(payload.Etapa, "AES-256-GCM") {
			t.Errorf("etapa de erro inesperada: %q", payload.Etapa)
		}
	})

	t.Run("metodo_get_http_405", func(t *testing.T) {
		resp, err := srv.Client().Get(srv.URL + "/mensagem")
		if err != nil {
			t.Fatalf("erro na requisição GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("esperado HTTP 405, obtido %d", resp.StatusCode)
		}
	})

	t.Run("json_invalido_http_400", func(t *testing.T) {
		resp, err := srv.Client().Post(srv.URL+"/mensagem", "application/json", strings.NewReader("{json-invalido"))
		if err != nil {
			t.Fatalf("erro na requisição POST com JSON inválido: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("esperado HTTP 400, obtido %d", resp.StatusCode)
		}
	})
}

func TestExecutarSetupEFluxoCompletoEmDisco(t *testing.T) {
	dirOriginal, err := os.Getwd()
	if err != nil {
		t.Fatalf("erro ao obter diretório atual: %v", err)
	}
	dirTemp := t.TempDir()
	if err := os.Chdir(dirTemp); err != nil {
		t.Fatalf("erro ao mudar para diretório temporário: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(dirOriginal)
	})

	if err := executarSetup(); err != nil {
		t.Fatalf("executarSetup falhou: %v", err)
	}

	arquivosEsperados := []struct {
		caminho     string
		chavePrivada bool
	}{
		{caminhoCAPub, false},
		{caminhoAlicePriv, true},
		{caminhoAliceCert, false},
		{caminhoBobPriv, true},
		{caminhoBobCert, false},
	}

	for _, item := range arquivosEsperados {
		info, err := os.Stat(item.caminho)
		if err != nil {
			t.Fatalf("arquivo esperado %s não foi criado: %v", item.caminho, err)
		}
		if info.Size() == 0 {
			t.Errorf("arquivo %s está vazio", item.caminho)
		}
		if runtime.GOOS != "windows" && item.chavePrivada && info.Mode().Perm() != 0600 {
			t.Errorf("permissão de %s deveria ser 0600, obtido %o", item.caminho, info.Mode().Perm())
		}
	}

	// Carrega os artefatos do disco e valida uma comunicação ponta a ponta completa.
	caPub, err := carregarChavePublica(caminhoCAPub)
	if err != nil {
		t.Fatalf("erro ao carregar CA: %v", err)
	}
	alicePriv, err := carregarChavePrivada(caminhoAlicePriv)
	if err != nil {
		t.Fatalf("erro ao carregar chave privada de Alice: %v", err)
	}
	aliceCert, err := carregarCertificado(caminhoAliceCert)
	if err != nil {
		t.Fatalf("erro ao carregar certificado de Alice: %v", err)
	}
	bobPriv, err := carregarChavePrivada(caminhoBobPriv)
	if err != nil {
		t.Fatalf("erro ao carregar chave privada de Bob: %v", err)
	}
	bobCert, err := carregarCertificado(caminhoBobCert)
	if err != nil {
		t.Fatalf("erro ao carregar certificado de Bob: %v", err)
	}

	bobPub, err := validarCertificado(bobCert, caPub)
	if err != nil {
		t.Fatalf("certificado de Bob gerado no setup deveria ser válido: %v", err)
	}

	msg := "Teste integrado após setup em disco."
	env, err := empacotarMensagem(msg, aliceCert, alicePriv, bobPub)
	if err != nil {
		t.Fatalf("erro ao empacotar mensagem: %v", err)
	}
	res, err := desempacotarMensagem(env, caPub, bobPriv)
	if err != nil {
		t.Fatalf("erro ao desempacotar mensagem: %v", err)
	}
	if res.Mensagem != msg {
		t.Errorf("mensagem obtida %q difere da esperada %q", res.Mensagem, msg)
	}
}

func TestHelpers(t *testing.T) {
	t.Run("corromperBase64_altera_bits", func(t *testing.T) {
		original := base64.StdEncoding.EncodeToString([]byte("enigma-wire"))
		corrompido := corromperBase64(original)
		if corrompido == original {
			t.Errorf("corromperBase64 deveria alterar o valor codificado")
		}
		decodificado, err := base64.StdEncoding.DecodeString(corrompido)
		if err != nil {
			t.Fatalf("resultado de corromperBase64 deveria continuar sendo Base64 válido: %v", err)
		}
		if decodificado[0] != ('e' ^ 0xFF) {
			t.Errorf("primeiro byte deveria ter os bits invertidos")
		}
	})

	t.Run("corromperBase64_entrada_invalida", func(t *testing.T) {
		if got := corromperBase64("!!!invalido!!!"); got != "corrompido" {
			t.Errorf("esperado 'corrompido', obtido %q", got)
		}
	})

	t.Run("truncarTexto", func(t *testing.T) {
		if got := truncarTexto("curto", 20); got != "curto" {
			t.Errorf("texto curto não deveria ser truncado: obtido %q", got)
		}
		if got := truncarTexto("abcdefghijklmnopqrstuvwxyz0123456789", 15); !strings.Contains(got, "...") || len(got) != 15 {
			t.Errorf("truncamento inesperado: %q (len=%d)", got, len(got))
		}
	})
}
