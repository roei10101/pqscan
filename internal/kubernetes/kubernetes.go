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
	"github.com/roei10101/pqscan/internal/yaml"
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
	for _, doc := range yaml.Parse(src) {
		if _, ok := doc.Get("apiVersion"); !ok {
			continue
		}
		kind, _ := doc.Get("kind")
		out = append(out, annotations(doc)...)
		switch kind.Value {
		case "Certificate":
			out = append(out, certificate(doc)...)
		case "LoadBalancerConfiguration", "IngressClassParams":
			out = append(out, sslPolicies(doc)...)
		case "ConfigMap", "Secret":
			out = append(out, data(doc, kind.Value)...)
		default:
			out = append(out, tlsLists(doc, tlsKinds[kind.Value])...)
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
func place(e yaml.Entry, fs ...finding.Finding) []finding.Finding {
	for i := range fs {
		fs[i].Line, fs[i].Column = e.Line, e.Column
	}
	return fs
}

// certificate checks the key that cert-manager creates for a Certificate.
// Its default is RSA. Default sizes differ between cert-manager versions, so
// a size is only named when the manifest sets it.
func certificate(doc yaml.Document) []finding.Finding {
	const what = "cert-manager Certificate"
	api, _ := doc.Get("apiVersion")
	if !strings.HasPrefix(api.Value, "cert-manager.io/") {
		return nil // Knative and others have a Certificate too
	}
	size, sized := doc.Get("spec.privateKey.size")
	bits, _ := strconv.Atoi(size.Value)

	at, set := doc.Get("spec.privateKey.algorithm")
	if !set {
		at, _ = doc.Get("kind")
		if sized {
			at = size
		}
		return place(at, rsaKey(bits, what+" without an algorithm gets"))
	}
	switch at.Value {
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
func tlsLists(doc yaml.Document, k tlsKind) []finding.Finding {
	if k.product == "" {
		return nil
	}
	var out []finding.Finding
	for i := 0; i < len(doc); {
		end := i + 1
		for end < len(doc) && doc[end].Path() == doc[i].Path() {
			end++
		}
		items := doc[i:end]
		i = end
		name := k.product + " " + items[0].Key
		switch {
		case !strings.HasPrefix(items[0].Parent, "spec"):
		case items[0].Key == k.groups:
			out = append(out, groupList(name, items)...)
		case items[0].Key == k.ciphers:
			out = append(out, cipherList(name, items)...)
		}
	}
	return out
}

// groupList judges a list as a whole, since one hybrid is enough. A list with
// a value that is not a literal is left alone: that value may be the hybrid.
func groupList(name string, items []yaml.Entry) []finding.Finding {
	var groups []string
	for _, e := range items {
		if e.Value == "" {
			return nil
		}
		groups = append(groups, e.Value)
	}
	return place(items[0], config.CheckGroups(name, strings.Join(groups, ":"))...)
}

// cipherList reports each problem once, at the first suite that has it.
func cipherList(name string, items []yaml.Entry) []finding.Finding {
	var suites []string
	first := make(map[string]yaml.Entry)
	for _, e := range items {
		suites = append(suites, e.Value)
		for _, f := range config.CheckCiphers(name, e.Value) {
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
func sslPolicies(doc yaml.Document) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		if e.Key != "sslPolicy" {
			continue
		}
		if f, ok := config.CheckELBPolicy(e.Value, elbMessage); ok {
			out = append(out, place(e, f)...)
		}
	}
	return out
}

// annotations checks the TLS settings that Ingresses and Services carry as
// annotations.
func annotations(doc yaml.Document) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		if e.Parent != "metadata.annotations" {
			continue
		}
		switch e.Key {
		case "alb.ingress.kubernetes.io/ssl-policy",
			"service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy":
			if f, ok := config.CheckELBPolicy(e.Value, elbMessage); ok {
				out = append(out, place(e, f)...)
			}
		case "nginx.ingress.kubernetes.io/ssl-ciphers",
			"nginx.ingress.kubernetes.io/proxy-ssl-ciphers":
			_, name, _ := strings.Cut(e.Key, "/")
			out = append(out, place(e, config.CheckCiphers("ingress-nginx "+name, e.Value)...)...)
		}
	}
	return out
}

// data checks what a ConfigMap or Secret holds: the global settings of
// ingress-nginx, configuration files, certificates and keys.
func data(doc yaml.Document, kind string) []finding.Finding {
	var out []finding.Finding
	for _, e := range doc {
		switch {
		case e.Parent == "data" && kind == "ConfigMap":
			switch e.Key {
			case "ssl-ecdh-curve":
				out = append(out, place(e, config.CheckGroups("ingress-nginx "+e.Key, e.Value)...)...)
			case "ssl-ciphers", "proxy-ssl-ciphers":
				out = append(out, place(e, config.CheckCiphers("ingress-nginx "+e.Key, e.Value)...)...)
			default:
				out = append(out, file(e)...)
			}
		case e.Parent == "stringData" && kind == "Secret":
			out = append(out, file(e)...)
		case e.Parent == "data", e.Parent == "binaryData":
			out = append(out, encoded(e)...)
		}
	}
	return out
}

// file scans a file embedded as a literal block. The key is its name.
// Findings are moved to their place in the manifest.
func file(e yaml.Entry) []finding.Finding {
	if !e.Block {
		return nil
	}
	content := []byte(e.Value)
	var fs []finding.Finding
	if (config.Detector{}).Match(e.Key) {
		fs = config.Detector{}.Scan(e.Key, content)
	}
	if holdsKeys(e.Key, content) {
		fs = append(fs, keys.Detector{}.Scan(e.Key, content)...)
	}
	for i := range fs {
		fs[i].Line += e.Line - 1
		fs[i].Column += e.Column - 1
	}
	return fs
}

// encoded scans certificates and keys in base64. Line numbers inside the
// encoded file mean nothing to a reader, so findings point at the value. The
// snippet is the key's name, because the line itself may be a private key.
func encoded(e yaml.Entry) []finding.Finding {
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e.Value), ""))
	if err != nil || !holdsKeys(e.Key, raw) {
		return nil
	}
	fs := place(e, keys.Detector{}.Scan(e.Key, raw)...)
	for i := range fs {
		fs[i].Snippet = e.Key
	}
	return fs
}

func holdsKeys(name string, content []byte) bool {
	return (keys.Detector{}).Match(name) || strings.Contains(string(content), "-----BEGIN ")
}
