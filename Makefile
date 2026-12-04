# Scellé — build et cross-compilation (CGO désactivé : binaires statiques).
# Convention commune de la suite (Arpent, Aplomb, Jalon, Géomètre) : go build
# avec les balises Wails, version injectée par -X …/internal/version.Version (le paquet main importe déjà « version »), ressources
# Windows (icône, manifeste, version) générées par tools/winres, archives
# scelle_<version>_windows_<arch>.zip publiées par GoReleaser.

BINARY   := scelle
PKG      := .
DIST     := dist
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo dev)
LDFLAGS  := -s -w -X github.com/maxb1906/scelle/internal/version.Version=$(VERSION)
# Exe du sous-système graphique (comme « wails build ») : la ligne de commande
# se rattache à la console parente.
WINLDFLAGS := $(LDFLAGS) -H windowsgui
GOFLAGS  := -trimpath
PLATFORMS := windows/amd64 windows/arm64
# Balises exigées par Wails pour une fenêtre de production (sans le CLI Wails).
# wv2runtime.error : ne jamais télécharger WebView2 (principe hors ligne), comme « wails build -webview2 error ».
WINTAGS  := desktop,production,wv2runtime.error

export CGO_ENABLED := 0

.PHONY: build-all windows linux frontend winres release-check suite-check $(PLATFORMS)

## windows : cible prioritaire (windows/amd64)
windows: windows/amd64

## build-all : windows/amd64 et windows/arm64 dans dist/
build-all: $(PLATFORMS)

$(PLATFORMS): frontend winres
	$(eval OS := $(word 1,$(subst /, ,$@)))
	$(eval ARCH := $(word 2,$(subst /, ,$@)))
	GOOS=$(OS) GOARCH=$(ARCH) go build $(GOFLAGS) -tags $(WINTAGS) -ldflags "$(WINLDFLAGS)" \
		-o $(DIST)/$(BINARY)-$(OS)-$(ARCH).exe $(PKG)

## frontend : interface graphique compilée dans frontend/dist (embarquée dans l'exe)
frontend:
	cd frontend && npm ci --no-audit --no-fund && npm run check && npm run build

## winres : icône, manifeste et version de l'exe (rsrc_windows_*.syso)
winres:
	go run ./tools/winres -version $(VERSION) -name "Scellé" -exe scelle -desc "Scelle - live triage collector for Windows (read-only)"

## linux : CLI seule (pas d'interface graphique) pour linux/amd64 et linux/arm64
linux:
	for a in amd64 arm64; do GOOS=linux GOARCH=$$a go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-linux-$$a $(PKG) || exit 1; done
