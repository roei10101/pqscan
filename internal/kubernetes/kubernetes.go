// Package kubernetes finds quantum-vulnerable cryptography in Kubernetes
// manifests: cert-manager certificates, the TLS settings of ingress
// controllers and gateways, and the configuration files and certificates
// that ConfigMaps and Secrets carry.
//
// Only literal values are judged. Helm templates are read as far as they are
// YAML, without rendering them.
package kubernetes

import (
	"encoding/base64"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/roei10101/pqscan/internal/config"
	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/keys"
	"github.com/roei10101/pqscan/internal/textpos"
)

// Detector scans Kubernetes manifests.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "kubernetes" }

// Match reports whether the file is YAML. Whether it holds manifests shows
// only in its content.
func (Detector) Match(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// Scan returns the findings in one file. YAML documents that are not
// Kubernetes objects are ignored.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	src := string(content)
	if !strings.Contains(src, "apiVersion") {
		return nil
	}
	var out []finding.Finding
	for _, doc := range parse(src) {
		if _, ok := doc.get("apiVersion"); !ok {
			continue
		}
		kind, _ := doc.get("kind")
		out = append(out, annotations(doc)...)
		switch kind.value {
		case "Certificate":
			out = append(out, certificate(doc)...)
		case "LoadBalancerConfiguration", "IngressClassParams":
			out = append(out, sslPolicies(doc)...)
		case "ConfigMap", "Secret":
			out = append(out, data(doc, kind.value)...)
		default:
			out = append(out, tlsLists(doc, tlsKinds[kind.value])...)
		}
	}
	if len(out) == 0 {
		return nil
	}
	idx := textpos.New(content)
	for i := range out {
		out[i].File = display
		if out[i].Snippet == "" {
			out[i].Snippet = idx.Snippet(out[i].Line)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// place puts findings at the value of e.
func place(e entry, fs ...finding.Finding) []finding.Finding {
	for i := range fs {
		fs[i].Line, fs[i].Column = e.line, e.column
	}
	return fs
}

// certificate checks the key that cert-manager creates for a Certificate.
// Its default is RSA. Default sizes differ between cert-manager versions, so
// a size is only named when the manifest sets it.
func certificate(doc document) []finding.Finding {
	const what = "cert-manager Certificate"
	api, _ := doc.get("apiVersion")
	if !strings.HasPrefix(api.value, "cert-manager.io/") {
		return nil // Knative and others have a Certificate too
	}
	size, sized := doc.get("spec.privateKey.size")
	bits, _ := strconv.Atoi(size.value)

	at, set := doc.get("spec.privateKey.algorithm")
	if !set {
		at, _ = doc.get("kind")
		if sized {
			at = size
		}
		return place(at, rsaKey(bits, what+" without an algorithm gets"))
	}
	switch at.value {
	case "RSA":
		return place(at, rsaKey(bits, what+" asks for"))
	case "ECDSA":
		algo := "EC"
		if bits > 0 {
			algo += " P-" + strconv.Itoa(bits)
		}
		return place(at, finding.New(finding.RuleECKey, algo, what+" asks for an elliptic-curve key"))
	case "Ed25519":
		return place(at, finding.New(finding.RuleEdDSA, "Ed25519", what+" asks for an Ed25519 key"))
	}
	return nil
}

func rsaKey(bits int, message string) finding.Finding {
	if bits == 0 {
		return finding.New(finding.RuleRSAKey, "RSA", message+" an RSA key")
	}
	algo := "RSA-" + strconv.Itoa(bits)
	if bits < 2048 {
		return finding.New(finding.RuleWeakKeySize, algo, message+" a "+strconv.Itoa(bits)+"-bit RSA key, below the 2048-bit minimum")
	}
	return finding.New(finding.RuleRSAKey, algo, message+" an "+algo+" key")
}

// tlsKind names the lists of TLS groups and cipher suites in the objects of
// one product.
type tlsKind struct {
	product, groups, ciphers string
}

var (
	traefik      = tlsKind{"Traefik", "curvePreferences", "cipherSuites"}
	envoyGateway = tlsKind{"Envoy Gateway", "ecdhCurves", "ciphers"}
	istio        = tlsKind{"Istio", "ecdhCurves", "cipherSuites"}

	tlsKinds = map[string]tlsKind{
		"TLSOption":           traefik,
		"ServersTransport":    traefik,
		"ServersTransportTCP": traefik,
		"ClientTrafficPolicy": envoyGateway,
		"EnvoyProxy":          envoyGateway,
		"Backend":             envoyGateway,
		"Gateway":             istio,
		"IstioOperator":       istio,
	}
)

// tlsLists judges the lists of groups and cipher suites. Items of one list
// follow each other in the document under the same path.
func tlsLists(doc document, k tlsKind) []finding.Finding {
	if k.product == "" {
		return nil
	}
	var out []finding.Finding
	for i := 0; i < len(doc); {
		end := i + 1
		for end < len(doc) && doc[end].path() == doc[i].path() {
			end++
		}
		items := doc[i:end]
		i = end
		name := k.product + " " + items[0].key
		switch {
		case !strings.HasPrefix(items[0].parent, "spec"):
		case items[0].key == k.groups:
			out = append(out, groupList(name, items)...)
		case items[0].key == k.ciphers:
			out = append(out, cipherList(name, items)...)
		}
	}
	return out
}

// groupList judges a list as a whole, since one hybrid is enough. A list with
// a value that is not a literal is left alone: that value may be the hybrid.
func groupList(name string, items []entry) []finding.Finding {
	var groups []string
	for _, e := range items {
		if e.value == "" {
			return nil
		}
		groups = append(groups, e.value)
	}
	return place(items[0], config.CheckGroups(name, strings.Join(groups, ":"))...)
}

// cipherList reports each problem once, at the first suite that has it.
func cipherList(name string, items []entry) []finding.Finding {
	var suites []string
	first := make(map[string]entry)
	for _, e := range items {
		suites = append(suites, e.value)
		for _, f := range config.CheckCiphers(name, e.value) {
			if _, ok := first[f.RuleID]; !ok {
				first[f.RuleID] = e
			}
		}
	}
	fs := config.CheckCiphers(name, strings.Join(suites, ":"))
	for i := range fs {
		place(first[fs[i].RuleID], fs[i:i+1]...)
	}
	return fs
}

const elbMessage = "load balancer policy offers only classical key exchange groups"

// sslPolicies checks the objects that configure AWS load balancers.
func sslPolicies(doc document) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		if e.key != "sslPolicy" {
			continue
		}
		if f, ok := config.CheckELBPolicy(e.value, elbMessage); ok {
			out = append(out, place(e, f)...)
		}
	}
	return out
}

// annotations checks the TLS settings that Ingresses and Services carry as
// annotations.
func annotations(doc document) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		if e.parent != "metadata.annotations" {
			continue
		}
		switch e.key {
		case "alb.ingress.kubernetes.io/ssl-policy",
			"service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy":
			if f, ok := config.CheckELBPolicy(e.value, elbMessage); ok {
				out = append(out, place(e, f)...)
			}
		case "nginx.ingress.kubernetes.io/ssl-ciphers",
			"nginx.ingress.kubernetes.io/proxy-ssl-ciphers":
			_, name, _ := strings.Cut(e.key, "/")
			out = append(out, place(e, config.CheckCiphers("ingress-nginx "+name, e.value)...)...)
		}
	}
	return out
}

// data checks what a ConfigMap or Secret holds: the global settings of
// ingress-nginx, configuration files, certificates and keys.
func data(doc document, kind string) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		switch {
		case e.parent == "data" && kind == "ConfigMap":
			switch e.key {
			case "ssl-ecdh-curve":
				out = append(out, place(e, config.CheckGroups("ingress-nginx "+e.key, e.value)...)...)
			case "ssl-ciphers", "proxy-ssl-ciphers":
				out = append(out, place(e, config.CheckCiphers("ingress-nginx "+e.key, e.value)...)...)
			default:
				out = append(out, file(e)...)
			}
		case e.parent == "stringData" && kind == "Secret":
			out = append(out, file(e)...)
		case e.parent == "data", e.parent == "binaryData":
			out = append(out, encoded(e)...)
		}
	}
	return out
}

// file scans a file embedded as a literal block. The key is its name.
// Findings are moved to their place in the manifest.
func file(e entry) []finding.Finding {
	if !e.block {
		return nil
	}
	content := []byte(e.value)
	var fs []finding.Finding
	if (config.Detector{}).Match(e.key) {
		fs = config.Detector{}.Scan(e.key, content)
	}
	if holdsKeys(e.key, content) {
		fs = append(fs, keys.Detector{}.Scan(e.key, content)...)
	}
	for i := range fs {
		fs[i].Line += e.line - 1
		fs[i].Column += e.column - 1
	}
	return fs
}

// encoded scans certificates and keys in base64. Line numbers inside the
// encoded file mean nothing to a reader, so findings point at the value. The
// snippet is the key's name, because the line itself may be a private key.
func encoded(e entry) []finding.Finding {
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e.value), ""))
	if err != nil || !holdsKeys(e.key, raw) {
		return nil
	}
	fs := place(e, keys.Detector{}.Scan(e.key, raw)...)
	for i := range fs {
		fs[i].Snippet = e.key
	}
	return fs
}

func holdsKeys(name string, content []byte) bool {
	return (keys.Detector{}).Match(name) || strings.Contains(string(content), "-----BEGIN ")
}
