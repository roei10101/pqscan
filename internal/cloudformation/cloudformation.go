// Package cloudformation finds quantum-vulnerable keys and TLS policies in
// AWS CloudFormation templates, written by hand or by a tool such as the AWS
// CDK or SAM.
//
// Only literal values are judged. Parameters, mappings and conditions are not
// resolved.
package cloudformation

import (
	"bytes"
	"path/filepath"
	"sort"
	"strings"

	"github.com/roei10101/pqscan/internal/cloudkey"
	"github.com/roei10101/pqscan/internal/config"
	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/textpos"
	"github.com/roei10101/pqscan/internal/yaml"
)

// Detector scans CloudFormation templates.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "cloudformation" }

// Match reports whether the file may be a template. Whether it is one shows
// only in its content.
func (Detector) Match(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml", ".json", ".template":
		return true
	}
	return false
}

// Scan returns the findings in one file. Files without CloudFormation
// resources are ignored.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	if !bytes.Contains(content, []byte("AWS::")) || !bytes.Contains(content, []byte("Resources")) {
		return nil
	}
	var docs []yaml.Document
	if bytes.HasPrefix(bytes.TrimSpace(content), []byte("{")) {
		docs = []yaml.Document{parseJSON(content)}
	} else {
		docs = yaml.Parse(string(content))
	}

	var out []finding.Finding
	var idx *textpos.Index
	for _, doc := range docs {
		for _, r := range resources(doc) {
			check, ok := checks[r.kind.Value]
			if !ok {
				continue
			}
			f, at, ok := check(r)
			if !ok {
				continue
			}
			if idx == nil {
				idx = textpos.New(content)
			}
			f.File = display
			f.Line, f.Column = at.Line, at.Column
			f.Snippet = idx.Snippet(f.Line)
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// resource is one entry of a template's Resources section.
type resource struct {
	kind yaml.Entry // the value of Type
	// props holds the top-level properties. One that is not a literal, such as
	// a reference, has an entry without a value.
	props map[string]yaml.Entry
	// partial is set when some properties can't be seen, because a macro or an
	// alias adds them. A property that seems to be left out may be set then.
	partial bool
}

// resources lists the resources of a template in file order.
func resources(doc yaml.Document) []*resource {
	var order []*resource
	byID := make(map[string]*resource)
	for _, e := range doc {
		rest, ok := strings.CutPrefix(e.Path(), "Resources.")
		if !ok {
			continue
		}
		id, rest, _ := strings.Cut(rest, ".")
		r := byID[id]
		if r == nil {
			r = &resource{props: make(map[string]yaml.Entry)}
			byID[id] = r
			order = append(order, r)
		}
		section, rest, nested := strings.Cut(rest, ".")
		switch {
		case section == "Type" && !nested:
			r.kind = e
		case section == "Properties" && !nested:
			r.partial = true // the whole mapping is an alias, a tag or in braces
		case section == "Properties":
			name, _, nested := strings.Cut(rest, ".")
			if name == "Fn::Transform" || name == "<<" {
				r.partial = true
			}
			if nested {
				e.Value = ""
			}
			if _, seen := r.props[name]; !seen {
				r.props[name] = e
			}
		}
	}
	return order
}

// valueOr returns the literal value of a property, or def when the property
// is left out. A property that is set to something else yields "".
func (r *resource) valueOr(name, def string) string {
	if e, ok := r.props[name]; ok {
		return e.Value
	}
	if r.partial {
		return ""
	}
	return def
}

// check judges one resource. It returns the finding and the value it is
// about, or false when there is nothing to report.
type check func(*resource) (finding.Finding, yaml.Entry, bool)

var checks = map[string]check{
	"AWS::KMS::Key": func(r *resource) (finding.Finding, yaml.Entry, bool) {
		u := cloudkey.KMSUse(r.valueOr("KeyUsage", "ENCRYPT_DECRYPT"))
		return key("KeySpec", "AWS KMS key", u)(r)
	},
	"AWS::CertificateManager::Certificate":  key("KeyAlgorithm", "ACM certificate", cloudkey.AnyUse),
	"AWS::ACMPCA::CertificateAuthority":     key("KeyAlgorithm", "AWS private CA", cloudkey.Signs),
	"AWS::EC2::KeyPair":                     keyPair,
	"AWS::ElasticLoadBalancingV2::Listener": listener,
}

// key checks a property that holds the AWS name of a key type.
func key(name, what string, u cloudkey.Use) check {
	return func(r *resource) (finding.Finding, yaml.Entry, bool) {
		at := r.props[name]
		f, ok := cloudkey.AWS(at.Value, what, u)
		return f, at, ok
	}
}

// keyPair checks an SSH key pair that EC2 creates. An imported key has its
// type in the key itself, and KeyType is ignored.
func keyPair(r *resource) (finding.Finding, yaml.Entry, bool) {
	const what = "EC2 key pair"
	if _, imported := r.props["PublicKeyMaterial"]; imported {
		return finding.Finding{}, r.kind, false
	}
	at, set := r.props["KeyType"]
	if !set {
		at = r.kind
	}
	switch r.valueOr("KeyType", "rsa") {
	case "rsa":
		if !set {
			return finding.New(finding.RuleRSAKey, "RSA", what+" without KeyType gets an RSA key"), at, true
		}
		return cloudkey.RSA(0, what, cloudkey.AnyUse), at, true
	case "ed25519":
		return cloudkey.Ed25519(what), at, true
	}
	return finding.Finding{}, at, false
}

// listener checks the TLS policy of a load balancer listener.
func listener(r *resource) (finding.Finding, yaml.Entry, bool) {
	at, set := r.props["SslPolicy"]
	message := "load balancer policy offers only classical key exchange groups"
	if !set {
		at = r.props["Protocol"]
		if at.Value != "HTTPS" && at.Value != "TLS" {
			return finding.Finding{}, at, false
		}
		message = "listener without SslPolicy gets a default that offers only classical key exchange groups"
	}
	f, ok := config.CheckELBPolicy(r.valueOr("SslPolicy", config.DefaultELBPolicy), message)
	return f, at, ok
}
