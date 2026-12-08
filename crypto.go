package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Constantes criptográficas do protocolo Enigma Wire.
const (
	tamanhoChaveRSA   = 2048 // RSA-2048 bits
	tamanhoChaveAES   = 32   // AES-256 (32 bytes)
	emissorPadraoCA   = "UTFPR-DV Root CA (SA28S)"
	versaoCertificado = "1.0"
)

// Erros sentinela para identificação precisa da camada de segurança violada.
var (
	ErrCertificadoInvalido = errors.New("certificado digital inválido ou adulterado (falha na verificação da CA)")
	ErrChaveAESInvalida    = errors.New("falha ao decifrar chave de sessão AES com RSA-2048 OAEP")
	ErrIntegridadeAES      = errors.New("falha de integridade AES-256-GCM (ciphertext ou nonce adulterado)")
	ErrIntegridadeHash     = errors.New("falha de integridade SHA-256 (hash da mensagem decifrada não confere)")
	ErrAssinaturaInvalida  = errors.New("assinatura digital RSA-PSS inválida (falha de autenticidade do remetente)")
)

// CertificadoDigital representa um certificado digital simulado em JSON,
// emitido e assinado digitalmente pela Autoridade Certificadora (CA) raiz.
type CertificadoDigital struct {
	Version      string `json:"version"`
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	Email        string `json:"email"`
	ValidFrom    string `json:"valid_from"`
	ValidUntil   string `json:"valid_until"`
	PublicKeyPEM string `json:"public_key_pem"`
	CASignature  string `json:"ca_signature"` // Base64 da assinatura RSA-PSS da CA
}

// payloadCertificado contém apenas os campos cobertos pela assinatura da CA
// (todos exceto ca_signature), garantindo serialização JSON determinística.
type payloadCertificado struct {
	Version      string `json:"version"`
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	Email        string `json:"email"`
	ValidFrom    string `json:"valid_from"`
	ValidUntil   string `json:"valid_until"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// EnvelopeSeguro é o pacote trafegado via HTTP/JSON entre Alice e Bob.
type EnvelopeSeguro struct {
	CertificadoRemetente CertificadoDigital `json:"certificado_remetente"`
	ChaveAESEncriptada   string             `json:"chave_aes_encriptada"` // Base64 (RSA-2048 OAEP)
	Nonce                string             `json:"nonce"`                // Base64 (12 bytes AES-GCM)
	Ciphertext           string             `json:"ciphertext"`           // Base64 (AES-256-GCM)
	HashSHA256           string             `json:"hash_sha256"`          // Hexadecimal (SHA-256 da mensagem original)
	AssinaturaDigital    string             `json:"assinatura_digital"`   // Base64 (RSA-PSS sobre o hash SHA-256)
}

// EtapaAuditoria registra o resultado individual de cada verificação de segurança.
type EtapaAuditoria struct {
	Nome    string
	Sucesso bool
	Detalhe string
}

// ResultadoDesempacotamento agrupa a mensagem decifrada e a trilha de auditoria.
type ResultadoDesempacotamento struct {
	Mensagem  string
	Remetente string
	Email     string
	Etapas    []EtapaAuditoria
	EtapaErro string
}

// gerarParChavesRSA gera um par de chaves RSA-2048 usando entropia criptográfica do SO.
func gerarParChavesRSA() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, tamanhoChaveRSA)
}

// codificarChavePrivadaPEM serializa uma chave privada RSA no formato PEM (PKCS#1).
func codificarChavePrivadaPEM(priv *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
}

// decodificarChavePrivadaPEM lê uma chave privada RSA a partir de bytes PEM.
func decodificarChavePrivadaPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	bloco, _ := pem.Decode(pemBytes)
	if bloco == nil {
		return nil, errors.New("bloco PEM de chave privada inválido")
	}
	return x509.ParsePKCS1PrivateKey(bloco.Bytes)
}

// codificarChavePublicaPEM serializa uma chave pública RSA no formato PEM (PKIX).
func codificarChavePublicaPEM(pub *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("erro ao serializar chave pública: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

// decodificarChavePublicaPEM extrai uma chave pública RSA de bytes PEM (PKIX).
func decodificarChavePublicaPEM(pemBytes []byte) (*rsa.PublicKey, error) {
	bloco, _ := pem.Decode(pemBytes)
	if bloco == nil {
		return nil, errors.New("bloco PEM de chave pública inválido")
	}
	pubInterface, err := x509.ParsePKIXPublicKey(bloco.Bytes)
	if err != nil {
		return nil, fmt.Errorf("erro ao interpretar chave pública: %w", err)
	}
	pubRSA, ok := pubInterface.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("a chave pública informada não é RSA")
	}
	return pubRSA, nil
}

// salvarChavePrivada grava uma chave privada PEM em disco com permissão restrita (0600).
func salvarChavePrivada(caminho string, priv *rsa.PrivateKey) error {
	return os.WriteFile(caminho, codificarChavePrivadaPEM(priv), 0600)
}

// carregarChavePrivada lê uma chave privada RSA de um arquivo PEM.
func carregarChavePrivada(caminho string) (*rsa.PrivateKey, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	return decodificarChavePrivadaPEM(dados)
}

// salvarChavePublica grava uma chave pública PEM em disco.
func salvarChavePublica(caminho string, pub *rsa.PublicKey) error {
	pemBytes, err := codificarChavePublicaPEM(pub)
	if err != nil {
		return err
	}
	return os.WriteFile(caminho, pemBytes, 0644)
}

// carregarChavePublica lê uma chave pública RSA de um arquivo PEM.
func carregarChavePublica(caminho string) (*rsa.PublicKey, error) {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	return decodificarChavePublicaPEM(dados)
}

// salvarCertificado grava o certificado digital simulado em formato JSON indentado.
func salvarCertificado(caminho string, cert CertificadoDigital) error {
	dados, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(caminho, dados, 0644)
}

// carregarCertificado carrega um certificado digital JSON do disco.
func carregarCertificado(caminho string) (CertificadoDigital, error) {
	var cert CertificadoDigital
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return cert, err
	}
	if err := json.Unmarshal(dados, &cert); err != nil {
		return cert, err
	}
	return cert, nil
}

// serializarPayloadCertificado produz os bytes canônicos do certificado para assinatura/verificação.
func serializarPayloadCertificado(cert CertificadoDigital) ([]byte, error) {
	payload := payloadCertificado{
		Version:      cert.Version,
		Issuer:       cert.Issuer,
		Subject:      cert.Subject,
		Email:        cert.Email,
		ValidFrom:    cert.ValidFrom,
		ValidUntil:   cert.ValidUntil,
		PublicKeyPEM: cert.PublicKeyPEM,
	}
	return json.Marshal(payload)
}

// emitirCertificado cria e assina um certificado digital JSON usando a chave privada da CA.
func emitirCertificado(subject, email string, pubKey *rsa.PublicKey, caPriv *rsa.PrivateKey) (CertificadoDigital, error) {
	pubPEM, err := codificarChavePublicaPEM(pubKey)
	if err != nil {
		return CertificadoDigital{}, err
	}

	agora := time.Now().UTC()
	cert := CertificadoDigital{
		Version:      versaoCertificado,
		Issuer:       emissorPadraoCA,
		Subject:      subject,
		Email:        email,
		ValidFrom:    agora.Format(time.RFC3339),
		ValidUntil:   agora.AddDate(1, 0, 0).Format(time.RFC3339),
		PublicKeyPEM: string(pubPEM),
	}

	dados, err := serializarPayloadCertificado(cert)
	if err != nil {
		return CertificadoDigital{}, err
	}

	// Calcula SHA-256 dos metadados do certificado e assina com a chave privada da CA (RSA-PSS).
	hash := sha256.Sum256(dados)
	assinatura, err := rsa.SignPSS(rand.Reader, caPriv, crypto.SHA256, hash[:], nil)
	if err != nil {
		return CertificadoDigital{}, fmt.Errorf("erro ao assinar certificado pela CA: %w", err)
	}
	cert.CASignature = base64.StdEncoding.EncodeToString(assinatura)

	return cert, nil
}

// validarCertificado verifica o período de validade e a assinatura digital da CA
// no certificado recebido, retornando a chave pública confiável do titular.
func validarCertificado(cert CertificadoDigital, caPub *rsa.PublicKey) (*rsa.PublicKey, error) {
	// 1. Validar janela temporal de validade do certificado.
	inicio, err := time.Parse(time.RFC3339, cert.ValidFrom)
	if err != nil {
		return nil, fmt.Errorf("%w: data valid_from malformada", ErrCertificadoInvalido)
	}
	fim, err := time.Parse(time.RFC3339, cert.ValidUntil)
	if err != nil {
		return nil, fmt.Errorf("%w: data valid_until malformada", ErrCertificadoInvalido)
	}
	agora := time.Now().UTC()
	if agora.Before(inicio) || agora.After(fim) {
		return nil, fmt.Errorf("%w: certificado fora do período de validade", ErrCertificadoInvalido)
	}

	// 2. Decodificar assinatura da CA em Base64.
	assinaturaCA, err := base64.StdEncoding.DecodeString(cert.CASignature)
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura da CA malformada", ErrCertificadoInvalido)
	}

	// 3. Recalcular o hash SHA-256 dos campos do certificado e verificar com a chave pública da CA.
	dados, err := serializarPayloadCertificado(cert)
	if err != nil {
		return nil, fmt.Errorf("%w: erro ao serializar certificado", ErrCertificadoInvalido)
	}
	hash := sha256.Sum256(dados)
	if err := rsa.VerifyPSS(caPub, crypto.SHA256, hash[:], assinaturaCA, nil); err != nil {
		return nil, fmt.Errorf("%w: assinatura da CA não confere", ErrCertificadoInvalido)
	}

	// 4. Extrair chave pública RSA do titular do certificado.
	pubTitular, err := decodificarChavePublicaPEM([]byte(cert.PublicKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("%w: chave pública do titular inválida", ErrCertificadoInvalido)
	}

	return pubTitular, nil
}

// empacotarMensagem executa todo o fluxo criptográfico do remetente (Alice):
//  1. Hash SHA-256 da mensagem original (integridade explícita)
//  2. Assinatura digital RSA-PSS sobre o hash SHA-256 (autenticidade e não-repúdio)
//  3. Cifragem simétrica AES-256-GCM com chave de sessão aleatória e nonce único (confidencialidade + integridade)
//  4. Cifragem assimétrica RSA-2048 OAEP da chave de sessão AES com a chave pública do destinatário
func empacotarMensagem(
	mensagem string,
	certRemetente CertificadoDigital,
	privRemetente *rsa.PrivateKey,
	pubDestinatario *rsa.PublicKey,
) (EnvelopeSeguro, error) {
	// Etapa 1: Hash SHA-256 da mensagem em texto claro.
	hashMsg := sha256.Sum256([]byte(mensagem))

	// Etapa 2: Assinatura digital (RSA-PSS + SHA-256) com a chave privada do remetente.
	assinatura, err := rsa.SignPSS(rand.Reader, privRemetente, crypto.SHA256, hashMsg[:], nil)
	if err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao assinar mensagem com RSA-PSS: %w", err)
	}

	// Etapa 3: Gerar chave simétrica aleatória de 256 bits (32 bytes) para esta sessão.
	chaveAES := make([]byte, tamanhoChaveAES)
	if _, err := io.ReadFull(rand.Reader, chaveAES); err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao gerar chave de sessão AES: %w", err)
	}

	// Inicializar cifra de bloco AES-256 em modo GCM (autenticado).
	blocoAES, err := aes.NewCipher(chaveAES)
	if err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao inicializar AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(blocoAES)
	if err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao inicializar modo GCM: %w", err)
	}

	// Gerar nonce único para cada mensagem cifrada.
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao gerar nonce AES-GCM: %w", err)
	}

	// Cifrar a mensagem (o GCM anexa automaticamente a tag de autenticação ao ciphertext).
	ciphertext := gcm.Seal(nil, nonce, []byte(mensagem), nil)

	// Etapa 4: Proteger a chave simétrica AES com RSA-2048 OAEP usando a chave pública do destinatário.
	chaveAESEncriptada, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubDestinatario, chaveAES, nil)
	if err != nil {
		return EnvelopeSeguro{}, fmt.Errorf("erro ao cifrar chave AES com RSA-OAEP: %w", err)
	}

	return EnvelopeSeguro{
		CertificadoRemetente: certRemetente,
		ChaveAESEncriptada:   base64.StdEncoding.EncodeToString(chaveAESEncriptada),
		Nonce:                base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:           base64.StdEncoding.EncodeToString(ciphertext),
		HashSHA256:           hex.EncodeToString(hashMsg[:]),
		AssinaturaDigital:    base64.StdEncoding.EncodeToString(assinatura),
	}, nil
}

// desempacotarMensagem executa a auditoria criptográfica completa no destinatário (Bob):
//  1. Validação do certificado digital do remetente junto à CA Raiz
//  2. Decifragem da chave de sessão AES-256 com a chave privada de Bob (RSA-2048 OAEP)
//  3. Decifragem e verificação de tag da mensagem (AES-256-GCM)
//  4. Verificação explícita do hash SHA-256 da mensagem decifrada
//  5. Verificação da assinatura digital (RSA-PSS + SHA-256) com a chave pública certificada de Alice
func desempacotarMensagem(
	env EnvelopeSeguro,
	caPub *rsa.PublicKey,
	privDestinatario *rsa.PrivateKey,
) (ResultadoDesempacotamento, error) {
	resultado := ResultadoDesempacotamento{
		Remetente: env.CertificadoRemetente.Subject,
		Email:     env.CertificadoRemetente.Email,
	}

	// Etapa 1: Validar identidade do remetente via Certificado Digital assinado pela CA.
	const etapa1 = "1. Validação do Certificado Digital (CA Raiz)"
	pubRemetente, err := validarCertificado(env.CertificadoRemetente, caPub)
	if err != nil {
		resultado.EtapaErro = etapa1
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
			Nome:    etapa1,
			Sucesso: false,
			Detalhe: err.Error(),
		})
		return resultado, err
	}
	resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
		Nome:    etapa1,
		Sucesso: true,
		Detalhe: fmt.Sprintf("Emitido por %s para %s <%s>", env.CertificadoRemetente.Issuer, env.CertificadoRemetente.Subject, env.CertificadoRemetente.Email),
	})

	// Etapa 2: Decifrar chave de sessão AES-256 com RSA-2048 OAEP.
	const etapa2 = "2. Decifragem da Chave de Sessão (RSA-2048 OAEP)"
	chaveAESCifrada, err := base64.StdEncoding.DecodeString(env.ChaveAESEncriptada)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: Base64 inválido", ErrChaveAESInvalida)
		resultado.EtapaErro = etapa2
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa2, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	chaveAES, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privDestinatario, chaveAESCifrada, nil)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: %v", ErrChaveAESInvalida, err)
		resultado.EtapaErro = etapa2
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa2, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
		Nome:    etapa2,
		Sucesso: true,
		Detalhe: fmt.Sprintf("Chave simétrica recuperada (%d bits)", len(chaveAES)*8),
	})

	// Etapa 3: Decifrar conteúdo da mensagem com AES-256-GCM (confidencialidade + integridade GCM).
	const etapa3 = "3. Decifragem da Mensagem (AES-256-GCM)"
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: nonce malformado", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: ciphertext malformado", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	blocoAES, err := aes.NewCipher(chaveAES)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: tamanho de chave AES inválido", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	gcm, err := cipher.NewGCM(blocoAES)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: falha ao instanciar GCM", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	if len(nonce) != gcm.NonceSize() {
		errDetalhe := fmt.Errorf("%w: tamanho de nonce inválido", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	plaintextBytes, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: tag de autenticação GCM rejeitada", ErrIntegridadeAES)
		resultado.EtapaErro = etapa3
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa3, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
		Nome:    etapa3,
		Sucesso: true,
		Detalhe: fmt.Sprintf("Conteúdo decifrado com tag GCM íntegra (%d bytes)", len(plaintextBytes)),
	})

	// Etapa 4: Verificação explícita de integridade via Hash SHA-256.
	const etapa4 = "4. Verificação de Integridade (SHA-256)"
	hashRecalculado := sha256.Sum256(plaintextBytes)
	hashRecebido, err := hex.DecodeString(env.HashSHA256)
	if err != nil || subtle.ConstantTimeCompare(hashRecalculado[:], hashRecebido) != 1 {
		resultado.EtapaErro = etapa4
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
			Nome:    etapa4,
			Sucesso: false,
			Detalhe: ErrIntegridadeHash.Error(),
		})
		return resultado, ErrIntegridadeHash
	}
	resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
		Nome:    etapa4,
		Sucesso: true,
		Detalhe: fmt.Sprintf("SHA-256 confere (%s)", truncarTexto(env.HashSHA256, 24)),
	})

	// Etapa 5: Verificação da assinatura digital (RSA-PSS + SHA-256) com a chave pública do remetente.
	const etapa5 = "5. Verificação da Assinatura Digital (RSA-PSS + SHA-256)"
	assinatura, err := base64.StdEncoding.DecodeString(env.AssinaturaDigital)
	if err != nil {
		errDetalhe := fmt.Errorf("%w: Base64 da assinatura inválido", ErrAssinaturaInvalida)
		resultado.EtapaErro = etapa5
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa5, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	if err := rsa.VerifyPSS(pubRemetente, crypto.SHA256, hashRecalculado[:], assinatura, nil); err != nil {
		errDetalhe := fmt.Errorf("%w: assinatura não corresponde ao hash ou à chave de %s", ErrAssinaturaInvalida, env.CertificadoRemetente.Subject)
		resultado.EtapaErro = etapa5
		resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{Nome: etapa5, Sucesso: false, Detalhe: errDetalhe.Error()})
		return resultado, errDetalhe
	}
	resultado.Etapas = append(resultado.Etapas, EtapaAuditoria{
		Nome:    etapa5,
		Sucesso: true,
		Detalhe: fmt.Sprintf("Autenticidade confirmada para %s", env.CertificadoRemetente.Subject),
	})

	resultado.Mensagem = string(plaintextBytes)
	return resultado, nil
}
