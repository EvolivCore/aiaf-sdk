package aidr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func app() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("app")) })
}

func serve(t *testing.T, handler http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(method, "https://shop.example"+path, nil))
	return recorder
}

func TestPolicyDocumentStatesWhatWasConfigured(t *testing.T) {
	handler, err := PolicyDocument(app(), RelyingPartyOptions{Issuer: "https://registry.example/", MinOAL: 1,
		MinAssurance: 1, Contact: "mailto:security@shop.example"})
	if err != nil {
		t.Fatal(err)
	}
	got := serve(t, handler, http.MethodGet, RelyingPartyPath)
	if got.Code != 200 || got.Header().Get("Content-Type") != "application/json" ||
		got.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("unexpected answer: %d %v", got.Code, got.Header())
	}
	var document map[string]any
	if err := json.Unmarshal(got.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"aiaf_relying_party": float64(1), "registries": []any{"https://registry.example"},
		"minimum_assurance": map[string]any{"agal": float64(1), "oal": float64(1)},
		"contact":           "mailto:security@shop.example"}
	if !reflect.DeepEqual(document, want) {
		t.Fatalf("got %v, want %v", document, want)
	}
	if head := serve(t, handler, http.MethodHead, RelyingPartyPath); head.Code != 200 || head.Body.Len() != 0 {
		t.Fatalf("HEAD: %d with %d bytes", head.Code, head.Body.Len())
	}
}

func TestPublishingIsNotConsentToBeListed(t *testing.T) {
	plain, _ := RelyingPartyDocument(RelyingPartyOptions{Issuer: "https://registry.example"})
	var document map[string]any
	_ = json.Unmarshal(plain, &document)
	if _, listed := document["directory_listing"]; listed {
		t.Fatal("directory_listing must be absent unless ListInDirectory is set")
	}
	if _, has := document["minimum_assurance"]; has {
		t.Fatal("no floors configured: minimum_assurance must be absent")
	}
	consenting, _ := RelyingPartyDocument(RelyingPartyOptions{Issuer: "https://registry.example", ListInDirectory: true})
	_ = json.Unmarshal(consenting, &document)
	if !reflect.DeepEqual(document["directory_listing"], []any{"https://registry.example"}) {
		t.Fatalf("directory_listing: %v", document["directory_listing"])
	}
}

func TestOnlyGetAndHeadOnTheExactPath(t *testing.T) {
	handler, _ := PolicyDocument(app(), RelyingPartyOptions{Issuer: "https://registry.example"})
	for _, probe := range [][2]string{{http.MethodPost, RelyingPartyPath}, {http.MethodGet, RelyingPartyPath + "/x"},
		{http.MethodGet, "/a" + RelyingPartyPath}, {http.MethodGet, "/"}} {
		if got := serve(t, handler, probe[0], probe[1]); got.Body.String() != "app" {
			t.Fatalf("%s %s was not passed to the application", probe[0], probe[1])
		}
	}
}

func TestAWrongSettingIsAnError(t *testing.T) {
	for _, options := range []RelyingPartyOptions{
		{}, {Issuer: "https://registry.example", Contact: "security@shop.example"},
		{Issuer: "https://registry.example", Contact: "javascript:alert(1)"},
		{Issuer: "https://registry.example", Contact: "mailto:a b@shop.example"},
		{Issuer: "https://registry.example", MinKAL: 9},
	} {
		if _, err := PolicyDocument(app(), options); err == nil {
			t.Fatalf("expected an error for %+v", options)
		}
	}
}
