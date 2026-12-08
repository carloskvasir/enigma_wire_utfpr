package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// Caminhos padrão dos artefatos da PKI simulada.
const (
	dirPKI           = "pki"
	caminhoCAPub     = "pki/ca_pub.pem"
	caminhoAlicePriv = "pki/alice_priv.pem"
	caminhoAliceCert = "pki/alice_cert.json"
	caminhoBobPriv   = "pki/bob_priv.pem"
	caminhoBobCert   = "pki/bob_cert.json"
)

// executarSetup inicializa a infraestrutura de chaves públicas (PKI) simulada:
// gera a Autoridade Certificadora (CA) Raiz, os pares de chaves RSA-2048 de Alice e Bob
// e emite os respectivos certificados digitais JSON assinados pela CA em ./pki/.
func executarSetup() error {
	imprimirBanner("ENIGMA WIRE UTFPR — SETUP PKI", "SA28S - Segurança e Auditoria em Sistemas (UTFPR-DV)")

	if err := os.MkdirAll(dirPKI, 0700); err != nil {
		return fmt.Errorf("erro ao criar diretório %s: %w", dirPKI, err)
	}

	// 1. Gerar par de chaves da Autoridade Certificadora (CA) Raiz.
	imprimirSecao("1. Autoridade Certificadora (CA Raiz)")
	caPriv, err := gerarParChavesRSA()
	if err != nil {
		return fmt.Errorf("erro ao gerar chaves da CA: %w", err)
	}
	if err := salvarChavePublica(caminhoCAPub, &caPriv.PublicKey); err != nil {
		return fmt.Errorf("erro ao salvar chave pública da CA: %w", err)
	}
	imprimirSucesso("CA Raiz inicializada (RSA-2048)", fmt.Sprintf("Chave pública salva em ./%s", filepath.ToSlash(caminhoCAPub)))

	// 2. Gerar chaves e certificado digital JSON de Alice.
	imprimirSecao("2. Identidade Digital de Alice (Remetente)")
	alicePriv, err := gerarParChavesRSA()
	if err != nil {
		return fmt.Errorf("erro ao gerar chaves de Alice: %w", err)
	}
	aliceCert, err := emitirCertificado("Alice", "alice@alunos.utfpr.edu.br", &alicePriv.PublicKey, caPriv)
	if err != nil {
		return fmt.Errorf("erro ao emitir certificado de Alice: %w", err)
	}
	if err := salvarChavePrivada(caminhoAlicePriv, alicePriv); err != nil {
		return fmt.Errorf("erro ao salvar chave privada de Alice: %w", err)
	}
	if err := salvarCertificado(caminhoAliceCert, aliceCert); err != nil {
		return fmt.Errorf("erro ao salvar certificado de Alice: %w", err)
	}
	imprimirSucesso("Chave privada de Alice gerada", fmt.Sprintf("./%s (permissão 0600)", filepath.ToSlash(caminhoAlicePriv)))
	imprimirSucesso("Certificado JSON de Alice emitido pela CA", fmt.Sprintf("./%s", filepath.ToSlash(caminhoAliceCert)))

	// 3. Gerar chaves e certificado digital JSON de Bob.
	imprimirSecao("3. Identidade Digital de Bob (Destinatário)")
	bobPriv, err := gerarParChavesRSA()
	if err != nil {
		return fmt.Errorf("erro ao gerar chaves de Bob: %w", err)
	}
	bobCert, err := emitirCertificado("Bob", "bob@alunos.utfpr.edu.br", &bobPriv.PublicKey, caPriv)
	if err != nil {
		return fmt.Errorf("erro ao emitir certificado de Bob: %w", err)
	}
	if err := salvarChavePrivada(caminhoBobPriv, bobPriv); err != nil {
		return fmt.Errorf("erro ao salvar chave privada de Bob: %w", err)
	}
	if err := salvarCertificado(caminhoBobCert, bobCert); err != nil {
		return fmt.Errorf("erro ao salvar certificado de Bob: %w", err)
	}
	imprimirSucesso("Chave privada de Bob gerada", fmt.Sprintf("./%s (permissão 0600)", filepath.ToSlash(caminhoBobPriv)))
	imprimirSucesso("Certificado JSON de Bob emitido pela CA", fmt.Sprintf("./%s", filepath.ToSlash(caminhoBobCert)))

	imprimirSecao("PKI Pronta para Uso")
	imprimirInfo("Próximo passo (Terminal 1)", "go run . bob")
	imprimirInfo("Próximo passo (Terminal 2)", "go run . alice")
	fmt.Println()
	return nil
}
