package main

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	enderecoBob = ":8080"
	urlBob      = "http://localhost:8080/mensagem"
)

// respostaServidor é o payload JSON retornado por Bob para Alice após a auditoria.
type respostaServidor struct {
	Status   string `json:"status"`
	Etapa    string `json:"etapa,omitempty"`
	Mensagem string `json:"mensagem"`
}

func main() {
	if len(os.Args) < 2 {
		imprimirUso()
		os.Exit(1)
	}

	comando := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch comando {
	case "setup":
		if err := executarSetup(); err != nil {
			imprimirErro("Falha no setup", err.Error())
			os.Exit(1)
		}
	case "bob":
		if err := executarBob(); err != nil {
			imprimirErro("Falha ao iniciar servidor de Bob", err.Error())
			os.Exit(1)
		}
	case "alice":
		if err := executarAlice(); err != nil {
			imprimirErro("Falha no cliente de Alice", err.Error())
			os.Exit(1)
		}
	default:
		imprimirUso()
		os.Exit(1)
	}
}

func imprimirUso() {
	imprimirBanner("ENIGMA WIRE UTFPR — CLI", "SA28S - Segurança e Auditoria em Sistemas (UTFPR-DV)")
	fmt.Println("Uso:")
	fmt.Println("  go run . setup   → Gera a CA Raiz, chaves RSA-2048 e certificados JSON em ./pki/")
	fmt.Println("  go run . bob     → Inicia o servidor HTTP receptor de Bob na porta :8080")
	fmt.Println("  go run . alice   → Inicia o cliente interativo de Alice com simulações MITM")
	fmt.Println()
}

// executarBob sobe o servidor HTTP receptor em :8080/mensagem e audita cada envelope recebido.
func executarBob() error {
	imprimirBanner("BOB — SERVIDOR RECEPTOR SEGURO", "Auditoria Criptográfica em Tempo Real (HTTP/JSON :8080)")

	caPub, err := carregarChavePublica(caminhoCAPub)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s (execute 'go run . setup' primeiro): %w", caminhoCAPub, err)
	}
	bobPriv, err := carregarChavePrivada(caminhoBobPriv)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s: %w", caminhoBobPriv, err)
	}
	bobCert, err := carregarCertificado(caminhoBobCert)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s: %w", caminhoBobCert, err)
	}

	imprimirSucesso("Identidade de Bob carregada", fmt.Sprintf("%s <%s>", bobCert.Subject, bobCert.Email))
	imprimirSucesso("Chave pública da CA Raiz carregada", caminhoCAPub)
	imprimirInfo("Endpoint ativo", "POST http://localhost:8080/mensagem")
	fmt.Printf("\n%sAguardando envelopes seguros de Alice... (Ctrl+C para encerrar)%s\n", corCinza, corReset)

	servidor := &http.Server{
		Addr:              enderecoBob,
		Handler:           novoHandlerBob(caPub, bobPriv),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return servidor.ListenAndServe()
}

// novoHandlerBob cria o mux HTTP do servidor receptor de Bob para uso em produção e testes.
func novoHandlerBob(caPub *rsa.PublicKey, bobPriv *rsa.PrivateKey) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mensagem", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			responderJSON(w, http.StatusMethodNotAllowed, respostaServidor{
				Status:   "erro",
				Mensagem: "Método não permitido. Utilize POST.",
			})
			return
		}

		var env EnvelopeSeguro
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			imprimirErro("Decodificação JSON", err.Error())
			responderJSON(w, http.StatusBadRequest, respostaServidor{
				Status:   "erro",
				Mensagem: "Envelope JSON inválido: " + err.Error(),
			})
			return
		}

		imprimirSecao(fmt.Sprintf("Novo Envelope Recebido (%s)", time.Now().Format("15:04:05")))
		imprimirInfo("Remetente declarado", fmt.Sprintf("%s <%s>", env.CertificadoRemetente.Subject, env.CertificadoRemetente.Email))
		imprimirInfo("Hash SHA-256 recebido", truncarTexto(env.HashSHA256, 32))
		imprimirInfo("Ciphertext AES-256-GCM", truncarTexto(env.Ciphertext, 32))
		imprimirInfo("Assinatura RSA-PSS", truncarTexto(env.AssinaturaDigital, 32))
		fmt.Println()

		// Executa as 5 etapas de verificação criptográfica em sequência.
		resultado, err := desempacotarMensagem(env, caPub, bobPriv)
		for _, etapa := range resultado.Etapas {
			if etapa.Sucesso {
				imprimirSucesso(etapa.Nome, etapa.Detalhe)
			} else {
				imprimirErro(etapa.Nome, etapa.Detalhe)
			}
		}

		if err != nil {
			fmt.Printf("\n  %s%s[HTTP 403 FORBIDDEN] Mensagem REJEITADA por violação de segurança!%s\n", corVermelho, corNegrito, corReset)
			responderJSON(w, http.StatusForbidden, respostaServidor{
				Status:   "rejeitado",
				Etapa:    resultado.EtapaErro,
				Mensagem: err.Error(),
			})
			return
		}

		imprimirCaixaMensagem(resultado.Remetente, resultado.Email, resultado.Mensagem)
		fmt.Printf("  %s%s[HTTP 200 OK] Todas as verificações criptográficas foram aprovadas!%s\n", corVerde, corNegrito, corReset)

		responderJSON(w, http.StatusOK, respostaServidor{
			Status:   "aceito",
			Mensagem: "Mensagem autenticada, íntegra e decifrada com sucesso por Bob.",
		})
	})

	return mux
}

// executarAlice inicia o cliente interativo com menu numérico para envio legítimo e simulações MITM.
func executarAlice() error {
	imprimirBanner("ALICE — CLIENTE SEGURO & SIMULADOR MITM", "Comunicação Híbrida (RSA-2048 OAEP + AES-256-GCM + RSA-PSS + CA)")

	caPub, err := carregarChavePublica(caminhoCAPub)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s (execute 'go run . setup' primeiro): %w", caminhoCAPub, err)
	}
	alicePriv, err := carregarChavePrivada(caminhoAlicePriv)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s: %w", caminhoAlicePriv, err)
	}
	aliceCert, err := carregarCertificado(caminhoAliceCert)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s: %w", caminhoAliceCert, err)
	}
	bobCert, err := carregarCertificado(caminhoBobCert)
	if err != nil {
		return fmt.Errorf("não foi possível carregar %s: %w", caminhoBobCert, err)
	}

	// Antes de enviar qualquer mensagem, Alice valida o certificado de Bob junto à CA Raiz.
	bobPub, err := validarCertificado(bobCert, caPub)
	if err != nil {
		return fmt.Errorf("certificado de Bob rejeitado pela CA: %w", err)
	}

	imprimirSucesso("Identidade de Alice carregada", fmt.Sprintf("%s <%s>", aliceCert.Subject, aliceCert.Email))
	imprimirSucesso("Certificado de Bob validado pela CA", fmt.Sprintf("%s <%s>", bobCert.Subject, bobCert.Email))
	imprimirInfo("Destino", urlBob)

	leitor := bufio.NewReader(os.Stdin)
	clienteHTTP := &http.Client{Timeout: 10 * time.Second}

	for {
		imprimirSecao("Menu de Testes ao Vivo")
		fmt.Printf("  %s[1]%s Envio legítimo %s(sucesso esperado — HTTP 200)%s\n", corVerde+corNegrito, corReset, corCinza, corReset)
		fmt.Printf("  %s[2]%s Simulação MITM: %sCertificado digital adulterado%s (falha na CA)\n", corAmarelo+corNegrito, corReset, corVermelho, corReset)
		fmt.Printf("  %s[3]%s Simulação MITM: %sAssinatura digital adulterada%s (falha na autenticidade)\n", corAmarelo+corNegrito, corReset, corVermelho, corReset)
		fmt.Printf("  %s[4]%s Simulação MITM: %sCiphertext AES adulterado%s (falha na integridade)\n", corAmarelo+corNegrito, corReset, corVermelho, corReset)
		fmt.Printf("  %s[0]%s Sair\n", corCinza+corNegrito, corReset)

		fmt.Printf("\n%sEscolha uma opção [0-4]: %s", corCiano+corNegrito, corReset)
		opcao, err := leitor.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				fmt.Println("\nEncerrando cliente de Alice.")
				return nil
			}
			return err
		}
		opcao = strings.TrimSpace(opcao)

		if opcao == "0" {
			fmt.Println("\nEncerrando cliente de Alice.")
			return nil
		}
		if opcao != "1" && opcao != "2" && opcao != "3" && opcao != "4" {
			imprimirAlerta("Opção inválida. Digite um número entre 0 e 4.")
			continue
		}

		fmt.Printf("%sDigite a mensagem (Enter para padrão): %s", corCiano, corReset)
		mensagem, err := leitor.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		mensagem = strings.TrimSpace(mensagem)
		if mensagem == "" {
			mensagem = "Transferência autorizada: R$ 1.500,00 para UTFPR-DV (SA28S)."
		}

		// Empacota legitimamente a mensagem primeiro (SHA-256 + RSA-PSS + AES-256-GCM + RSA-OAEP).
		envelope, err := empacotarMensagem(mensagem, aliceCert, alicePriv, bobPub)
		if err != nil {
			imprimirErro("Erro ao empacotar mensagem", err.Error())
			continue
		}

		imprimirSecao("Preparação do Envelope Criptográfico")
		imprimirSucesso("Hash SHA-256 calculado", truncarTexto(envelope.HashSHA256, 32))
		imprimirSucesso("Assinatura digital RSA-PSS gerada", truncarTexto(envelope.AssinaturaDigital, 32))
		imprimirSucesso("Mensagem cifrada com AES-256-GCM", truncarTexto(envelope.Ciphertext, 32))
		imprimirSucesso("Chave de sessão AES protegida com RSA-2048 OAEP", truncarTexto(envelope.ChaveAESEncriptada, 32))

		// Aplica a adulteração MITM em trânsito, caso selecionada.
		switch opcao {
		case "2":
			imprimirAlerta("MITM interceptou o pacote e alterou o campo 'subject' do certificado para 'Mallory (Atacante)'!")
			envelope.CertificadoRemetente.Subject = "Mallory (Atacante)"
		case "3":
			imprimirAlerta("MITM interceptou o pacote e corrompeu bits da assinatura digital RSA-PSS!")
			envelope.AssinaturaDigital = corromperBase64(envelope.AssinaturaDigital)
		case "4":
			imprimirAlerta("MITM interceptou o pacote e alterou bits do ciphertext AES-256-GCM!")
			envelope.Ciphertext = corromperBase64(envelope.Ciphertext)
		}

		enviarEnvelope(clienteHTTP, envelope)
	}
}

// enviarEnvelope envia o EnvelopeSeguro via HTTP POST para Bob e exibe a resposta formatada.
func enviarEnvelope(cliente *http.Client, env EnvelopeSeguro) {
	corpo, err := json.Marshal(env)
	if err != nil {
		imprimirErro("Serialização JSON", err.Error())
		return
	}

	resp, err := cliente.Post(urlBob, "application/json", bytes.NewReader(corpo))
	if err != nil {
		imprimirErro("Conexão com Bob falhou", fmt.Sprintf("verifique se 'go run . bob' está rodando em :8080 (%v)", err))
		return
	}
	defer resp.Body.Close()

	var resposta respostaServidor
	_ = json.NewDecoder(resp.Body).Decode(&resposta)

	imprimirSecao("Resposta de Bob")
	if resp.StatusCode == http.StatusOK {
		imprimirSucesso(fmt.Sprintf("HTTP %d OK", resp.StatusCode), resposta.Mensagem)
	} else {
		detalhe := resposta.Mensagem
		if resposta.Etapa != "" {
			detalhe = fmt.Sprintf("[%s] %s", resposta.Etapa, resposta.Mensagem)
		}
		imprimirErro(fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)), detalhe)
	}
}

// corromperBase64 decodifica uma string Base64, inverte os bits do primeiro byte e recodifica.
func corromperBase64(valor string) string {
	dados, err := base64.StdEncoding.DecodeString(valor)
	if err != nil || len(dados) == 0 {
		return "corrompido"
	}
	dados[0] ^= 0xFF
	return base64.StdEncoding.EncodeToString(dados)
}

// responderJSON escreve uma resposta HTTP com Content-Type application/json.
func responderJSON(w http.ResponseWriter, status int, payload respostaServidor) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
