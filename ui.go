package main

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Códigos ANSI para formatação de terminal (sem dependências externas).
const (
	corReset    = "\033[0m"
	corNegrito  = "\033[1m"
	corCinza    = "\033[90m"
	corVermelho = "\033[31m"
	corVerde    = "\033[32m"
	corAmarelo  = "\033[33m"
	corAzul     = "\033[34m"
	corMagenta  = "\033[35m"
	corCiano    = "\033[36m"
)

// imprimirBanner exibe um cabeçalho destacado em caixa Unicode.
func imprimirBanner(titulo, subtitulo string) {
	largura := 66
	if l := utf8.RuneCountInString(titulo) + 4; l > largura {
		largura = l
	}
	if l := utf8.RuneCountInString(subtitulo) + 4; l > largura {
		largura = l
	}

	borda := strings.Repeat("─", largura)
	fmt.Printf("\n%s%s╭%s╮%s\n", corCiano, corNegrito, borda, corReset)
	imprimirLinhaCaixa(titulo, largura, corCiano+corNegrito)
	if subtitulo != "" {
		imprimirLinhaCaixa(subtitulo, largura, corCinza)
	}
	fmt.Printf("%s%s╰%s╯%s\n\n", corCiano, corNegrito, borda, corReset)
}

// imprimirLinhaCaixa imprime uma linha centralizada dentro da caixa Unicode.
func imprimirLinhaCaixa(texto string, largura int, corTexto string) {
	comprimento := utf8.RuneCountInString(texto)
	espacoTotal := largura - comprimento
	if espacoTotal < 0 {
		espacoTotal = 0
	}
	esq := espacoTotal / 2
	dir := espacoTotal - esq
	fmt.Printf("%s│%s%s%s%s%s%s%s│%s\n",
		corCiano+corNegrito, corReset,
		strings.Repeat(" ", esq),
		corTexto, texto, corReset,
		strings.Repeat(" ", dir),
		corCiano+corNegrito, corReset,
	)
}

// imprimirSecao exibe um divisor visual de seção no terminal.
func imprimirSecao(titulo string) {
	fmt.Printf("\n%s%s▸ %s%s\n", corAzul, corNegrito, titulo, corReset)
	fmt.Printf("%s%s%s\n", corCinza, strings.Repeat("─", 68), corReset)
}

// imprimirSucesso exibe um check verde (✔) com etapa e detalhe.
func imprimirSucesso(etapa, detalhe string) {
	if detalhe != "" {
		fmt.Printf("  %s%s✔%s %s%s%s %s— %s%s\n",
			corVerde, corNegrito, corReset,
			corNegrito, etapa, corReset,
			corCinza, detalhe, corReset,
		)
		return
	}
	fmt.Printf("  %s%s✔%s %s%s%s\n", corVerde, corNegrito, corReset, corNegrito, etapa, corReset)
}

// imprimirErro exibe um marcador vermelho (✖) com etapa e motivo da falha.
func imprimirErro(etapa, motivo string) {
	if motivo != "" {
		fmt.Printf("  %s%s✖%s %s%s%s %s— %s%s\n",
			corVermelho, corNegrito, corReset,
			corVermelho+corNegrito, etapa, corReset,
			corVermelho, motivo, corReset,
		)
		return
	}
	fmt.Printf("  %s%s✖%s %s%s%s\n", corVermelho, corNegrito, corReset, corVermelho+corNegrito, etapa, corReset)
}

// imprimirInfo exibe um par rótulo/valor formatado.
func imprimirInfo(rotulo, valor string) {
	fmt.Printf("  %s• %s:%s %s\n", corCiano, rotulo, corReset, valor)
}

// imprimirAlerta exibe um aviso em amarelo (usado em simulações MITM).
func imprimirAlerta(mensagem string) {
	fmt.Printf("  %s%s⚠ ALERTA:%s %s%s%s\n", corAmarelo, corNegrito, corReset, corAmarelo, mensagem, corReset)
}

// imprimirCaixaMensagem exibe a mensagem decifrada em destaque verde.
func imprimirCaixaMensagem(remetente, email, mensagem string) {
	largura := 66
	cabecalho := fmt.Sprintf("Mensagem de %s <%s>", remetente, email)
	if l := utf8.RuneCountInString(cabecalho) + 4; l > largura {
		largura = l
	}
	if l := utf8.RuneCountInString(mensagem) + 4; l > largura {
		largura = l
	}

	borda := strings.Repeat("─", largura)
	fmt.Printf("\n%s%s╭%s╮%s\n", corVerde, corNegrito, borda, corReset)
	fmt.Printf("%s│%s  %s%s%s%s%s│%s\n",
		corVerde+corNegrito, corReset,
		corCinza, cabecalho, corReset,
		strings.Repeat(" ", maxInt(0, largura-2-utf8.RuneCountInString(cabecalho))),
		corVerde+corNegrito, corReset,
	)
	fmt.Printf("%s│%s  %s%s%s%s%s│%s\n",
		corVerde+corNegrito, corReset,
		corVerde+corNegrito, mensagem, corReset,
		strings.Repeat(" ", maxInt(0, largura-2-utf8.RuneCountInString(mensagem))),
		corVerde+corNegrito, corReset,
	)
	fmt.Printf("%s%s╰%s╯%s\n", corVerde, corNegrito, borda, corReset)
}

// truncarTexto abrevia strings longas (hashes, Base64) para exibição limpa.
func truncarTexto(s string, limite int) string {
	if len(s) <= limite || limite < 10 {
		return s
	}
	meio := (limite - 3) / 2
	return s[:meio] + "..." + s[len(s)-meio:]
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
