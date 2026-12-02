package aidr

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// RelyingPartyPath is where a site may publish its own statement that it verifies AIAF agents
// (AIAF §6.5). Publishing is optional and nothing in this package serves it unless the site wraps
// its handler with PolicyDocument.
const RelyingPartyPath = "/.well-known/aiaf-relying-party"

// RelyingPartyOptions is what the published document says. Take the floors from the Policy the
// Verifier enforces, so the two cannot drift.
type RelyingPartyOptions struct {
	// Issuer is the registry the site trusts, exactly as in credentials' "iss". Required.
	Issuer string
	// MinAssurance (AgAL), MinOAL and MinKAL are the floors the site enforces; zero is left out.
	// Policy enforces MinAssurance and MinKAL; state MinOAL only if your handler checks Result.OAL.
	MinAssurance int
	MinOAL       int
	MinKAL       int
	// Contact, if set, is a mailto: or https:// address for questions about agent access.
	Contact string
	// ListInDirectory also states, in the document, that the registry may name this site in its
	// public list of verifying sites. The registry reads the document only when someone asks it
	// to (POST <issuer>/v1/sites) and removes the site when this consent is gone.
	ListInDirectory bool
}

// RelyingPartyDocument is the JSON document for the options.
func RelyingPartyDocument(options RelyingPartyOptions) ([]byte, error) {
	issuer := strings.TrimRight(options.Issuer, "/")
	if issuer == "" {
		return nil, errors.New("aidr: RelyingPartyOptions.Issuer is required")
	}
	document := map[string]any{"aiaf_relying_party": 1, "registries": []string{issuer}}
	floors := map[string]int{}
	for name, level := range map[string]int{"agal": options.MinAssurance, "oal": options.MinOAL, "kal": options.MinKAL} {
		if level < 0 || level > 4 {
			return nil, errors.New("aidr: assurance floors are 0 to 4")
		}
		if level > 0 {
			floors[name] = level
		}
	}
	if len(floors) > 0 {
		document["minimum_assurance"] = floors
	}
	if options.Contact != "" {
		ok := strings.HasPrefix(options.Contact, "mailto:") || strings.HasPrefix(options.Contact, "https://")
		if !ok || strings.ContainsAny(options.Contact, " \t\r\n") || len(options.Contact) > 320 {
			return nil, errors.New("aidr: Contact must be a mailto: or https:// address")
		}
		document["contact"] = options.Contact
	}
	if options.ListInDirectory {
		document["directory_listing"] = []string{issuer}
	}
	return json.Marshal(document)
}

// PolicyDocument wraps a handler so that GET and HEAD on RelyingPartyPath answer with the site's
// document; every other request goes to next untouched. It calls nobody. Wrap it outside
// Verifier.Middleware, so the document is readable without a credential:
//
//	handler, err := aidr.PolicyDocument(verifier.Middleware(app, true), aidr.RelyingPartyOptions{
//		Issuer: "https://api.evolivcore.com", MinKAL: policy.MinKAL})
func PolicyDocument(next http.Handler, options RelyingPartyOptions) (http.Handler, error) {
	body, err := RelyingPartyDocument(options)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != RelyingPartyPath || (request.Method != http.MethodGet && request.Method != http.MethodHead) {
			next.ServeHTTP(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "public, max-age=3600")
		writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
		writer.WriteHeader(http.StatusOK)
		if request.Method == http.MethodGet {
			_, _ = writer.Write(body)
		}
	}), nil
}
