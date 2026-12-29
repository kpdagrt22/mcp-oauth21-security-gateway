package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

type openAPIDoc struct {
	OpenAPI    string                          `yaml:"openapi"`
	Paths      map[string]map[string]operation `yaml:"paths"`
	Components struct {
		Schemas         map[string]schemaNode     `yaml:"schemas"`
		SecuritySchemes map[string]securityScheme `yaml:"securitySchemes"`
	} `yaml:"components"`
}

type operation struct {
	OperationID string                 `yaml:"operationId"`
	Security    []map[string][]string  `yaml:"security"`
	Parameters  []parameter            `yaml:"parameters"`
	RequestBody *requestBody           `yaml:"requestBody"`
	Responses   map[string]apiResponse `yaml:"responses"`
}

type parameter struct {
	Name     string     `yaml:"name"`
	In       string     `yaml:"in"`
	Required bool       `yaml:"required"`
	Schema   schemaNode `yaml:"schema"`
}

type requestBody struct {
	Required bool                 `yaml:"required"`
	Content  map[string]mediaType `yaml:"content"`
}

type mediaType struct {
	Schema schemaNode `yaml:"schema"`
}

type apiResponse struct {
	Description string               `yaml:"description"`
	Content     map[string]mediaType `yaml:"content"`
}

type securityScheme struct {
	Type         string `yaml:"type"`
	Scheme       string `yaml:"scheme"`
	BearerFormat string `yaml:"bearerFormat"`
}

type schemaNode map[string]any

// UnmarshalYAML decodes a schema object and normalizes nested maps so they can
// be inspected with map[string]any assertions regardless of yaml.v3 defaults.
func (s *schemaNode) UnmarshalYAML(value *yaml.Node) error {
	var raw any
	if err := value.Decode(&raw); err != nil {
		return err
	}
	normalized, err := normalizeYAMLValue(raw)
	if err != nil {
		return err
	}
	mapping, ok := normalized.(map[string]any)
	if !ok {
		return fmt.Errorf("schema node must be a mapping, got %T", normalized)
	}
	*s = mapping
	return nil
}

func normalizeYAMLValue(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		normalized := make(map[string]any, len(typed))
		for key, child := range typed {
			normChild, err := normalizeYAMLValue(child)
			if err != nil {
				return nil, err
			}
			normalized[key] = normChild
		}
		return normalized, nil
	case map[any]any:
		normalized := make(map[string]any, len(typed))
		for rawKey, child := range typed {
			key, ok := rawKey.(string)
			if !ok {
				return nil, fmt.Errorf("OpenAPI mapping key has type %T, want string", rawKey)
			}
			normChild, err := normalizeYAMLValue(child)
			if err != nil {
				return nil, err
			}
			normalized[key] = normChild
		}
		return normalized, nil
	case []any:
		normalized := make([]any, len(typed))
		for i, child := range typed {
			normChild, err := normalizeYAMLValue(child)
			if err != nil {
				return nil, err
			}
			normalized[i] = normChild
		}
		return normalized, nil
	default:
		return value, nil
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()

	root := os.DirFS(filepath.Join("..", ".."))
	data, err := fs.ReadFile(root, name)
	if err != nil {
		t.Fatalf("read fixture %q: %v", name, err)
	}
	return data
}

func loadOpenAPI(t *testing.T) openAPIDoc {
	t.Helper()

	var doc openAPIDoc
	if err := yaml.Unmarshal(readFixture(t, "api/openapi.yaml"), &doc); err != nil {
		t.Fatalf("yaml.Unmarshal(openapi.yaml): %v", err)
	}
	return doc
}

func requireOperation(t *testing.T, doc openAPIDoc, path, method string) operation {
	t.Helper()

	pathItem, ok := doc.Paths[path]
	if !ok {
		t.Fatalf("OpenAPI path %q is missing", path)
	}
	op, ok := pathItem[method]
	if !ok {
		t.Fatalf("OpenAPI operation %s %s is missing", method, path)
	}
	if op.OperationID == "" {
		t.Errorf("operation %s %s has no operationId", method, path)
	}
	return op
}

func requireParameter(t *testing.T, op operation, name, in string) parameter {
	t.Helper()

	for _, param := range op.Parameters {
		if param.Name == name && param.In == in {
			return param
		}
	}
	t.Fatalf("parameter %q in %q is missing", name, in)
	return parameter{}
}

func requireSchemaRef(t *testing.T, doc openAPIDoc, node schemaNode, want string) schemaNode {
	t.Helper()

	ref, ok := node["$ref"].(string)
	if !ok || ref != want {
		t.Fatalf("schema $ref = %v, want %q", node["$ref"], want)
	}
	name := strings.TrimPrefix(want, "#/components/schemas/")
	resolved, ok := doc.Components.Schemas[name]
	if !ok {
		t.Fatalf("component schema %q is missing", name)
	}
	return resolved
}

func requireResponseSchema(t *testing.T, op operation, status, contentType string) schemaNode {
	t.Helper()

	resp, ok := op.Responses[status]
	if !ok {
		t.Fatalf("response %s is missing", status)
	}
	mt, ok := resp.Content[contentType]
	if !ok {
		t.Fatalf("response %s does not define content type %q", status, contentType)
	}
	if len(mt.Schema) == 0 {
		t.Fatalf("response %s content %q has no schema", status, contentType)
	}
	return mt.Schema
}

func requireProblemResponse(t *testing.T, op operation, status string) {
	t.Helper()

	schema := requireResponseSchema(t, op, status, "application/problem+json")
	if ref, _ := schema["$ref"].(string); ref != "#/components/schemas/Problem" {
		t.Errorf("response %s problem schema $ref = %v, want #/components/schemas/Problem", status, schema["$ref"])
	}
}

func schemaProperty(t *testing.T, schema schemaNode, name string) schemaNode {
	t.Helper()

	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema has no properties object")
	}
	raw, ok := properties[name]
	if !ok {
		t.Fatalf("schema property %q is missing", name)
	}
	property, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("schema property %q is not an object", name)
	}
	return schemaNode(property)
}

func nestedSchema(t *testing.T, schema schemaNode, key string) schemaNode {
	t.Helper()

	raw, ok := schema[key]
	if !ok {
		t.Fatalf("schema key %q is missing", key)
	}
	node, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("schema key %q is not an object", key)
	}
	return schemaNode(node)
}

func requireStringList(t *testing.T, schema schemaNode, key string) []string {
	t.Helper()

	raw, ok := schema[key]
	if !ok {
		t.Fatalf("schema key %q is missing", key)
	}
	items, ok := raw.([]any)
	if !ok {
		t.Fatalf("schema key %q is not a list", key)
	}
	values := make([]string, 0, len(items))
	for i, item := range items {
		value, ok := item.(string)
		if !ok {
			t.Fatalf("schema key %q item %d is not a string", key, i)
		}
		values = append(values, value)
	}
	return values
}

func requireContainsAll(t *testing.T, label string, got []string, want ...string) {
	t.Helper()

	set := make(map[string]struct{}, len(got))
	for _, value := range got {
		set[value] = struct{}{}
	}
	for _, value := range want {
		if _, ok := set[value]; !ok {
			t.Errorf("%s = %v, missing required value %q", label, got, value)
		}
	}
}

func schemaListRefs(t *testing.T, schema schemaNode, key string) []string {
	t.Helper()

	raw, ok := schema[key]
	if !ok {
		t.Fatalf("schema key %q is missing", key)
	}
	items, ok := raw.([]any)
	if !ok {
		t.Fatalf("schema key %q is not a list", key)
	}
	refs := make([]string, 0, len(items))
	for i, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("schema key %q item %d is not an object", key, i)
		}
		ref, ok := entry["$ref"].(string)
		if !ok {
			t.Fatalf("schema key %q item %d has no $ref", key, i)
		}
		refs = append(refs, ref)
	}
	return refs
}

func TestOpenAPIVersionAndSecurity(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)
	if doc.OpenAPI != "3.1.0" {
		t.Fatalf("openapi = %q, want 3.1.0", doc.OpenAPI)
	}

	scheme, ok := doc.Components.SecuritySchemes["bearerAuth"]
	if !ok {
		t.Fatal("bearerAuth security scheme is missing")
	}
	if scheme.Type != "http" || scheme.Scheme != "bearer" || scheme.BearerFormat != "JWT" {
		t.Errorf("bearerAuth = %+v, want HTTP bearer JWT scheme", scheme)
	}
	dpop, ok := doc.Components.SecuritySchemes["dpopAuth"]
	if !ok {
		t.Fatal("dpopAuth security scheme is missing")
	}
	if dpop.Type != "http" || dpop.Scheme != "dpop" || dpop.BearerFormat != "JWT" {
		t.Errorf("dpopAuth = %+v, want HTTP DPoP JWT scheme", dpop)
	}
}

func TestOAuthDiscoveryAndAuthorizeContract(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)

	discovery := requireOperation(t, doc, "/.well-known/oauth-authorization-server", "get")
	discoverySchema := requireResponseSchema(t, discovery, "200", "application/json")
	metadata := requireSchemaRef(t, doc, discoverySchema, "#/components/schemas/AuthorizationServerMetadata")
	requireContainsAll(t, "metadata.required",
		requireStringList(t, metadata, "required"),
		"issuer",
		"authorization_endpoint",
		"token_endpoint",
		"revocation_endpoint",
		"response_types_supported",
		"grant_types_supported",
		"code_challenge_methods_supported",
		"token_endpoint_auth_methods_supported",
	)

	resource := requireOperation(t, doc, "/.well-known/oauth-protected-resource/mcp", "get")
	resourceMetadata := requireSchemaRef(t, doc, requireResponseSchema(t, resource, "200", "application/json"), "#/components/schemas/ProtectedResourceMetadata")
	requireContainsAll(t, "ProtectedResourceMetadata.required",
		requireStringList(t, resourceMetadata, "required"),
		"resource", "authorization_servers", "bearer_methods_supported",
	)

	challengeMethods := nestedSchema(t, schemaProperty(t, metadata, "code_challenge_methods_supported"), "items")
	if challengeMethods["const"] != "S256" {
		t.Errorf("code_challenge_methods_supported.items.const = %v, want S256", challengeMethods["const"])
	}
	grantTypes := nestedSchema(t, schemaProperty(t, metadata, "grant_types_supported"), "items")
	if got := strings.Join(requireStringList(t, grantTypes, "enum"), ","); got != "authorization_code,refresh_token,urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("grant_types_supported.items.enum = %q, want only authorization_code, refresh_token and jwt-bearer", got)
	}
	authMethods := nestedSchema(t, schemaProperty(t, metadata, "token_endpoint_auth_methods_supported"), "items")
	if got := strings.Join(requireStringList(t, authMethods, "enum"), ","); got != "none,client_secret_basic,client_secret_post,private_key_jwt,tls_client_auth" {
		t.Errorf("token_endpoint_auth_methods_supported.items.enum = %q", got)
	}
	dpopAlgs := nestedSchema(t, schemaProperty(t, metadata, "dpop_signing_alg_values_supported"), "items")
	if got := strings.Join(requireStringList(t, dpopAlgs, "enum"), ","); got != "ES256,ES384,ES512,PS256,PS384,PS512,RS256,RS384,RS512,EdDSA" {
		t.Errorf("dpop_signing_alg_values_supported.items.enum = %q", got)
	}
	requireProblemResponse(t, discovery, "500")

	authorize := requireOperation(t, doc, "/oauth/authorize", "get")
	responseType := requireParameter(t, authorize, "response_type", "query")
	if !responseType.Required || responseType.Schema["const"] != "code" {
		t.Errorf("response_type = required:%v const:%v, want required const code", responseType.Required, responseType.Schema["const"])
	}
	clientID := requireParameter(t, authorize, "client_id", "query")
	if !clientID.Required {
		t.Error("client_id must be required")
	}
	redirectURI := requireParameter(t, authorize, "redirect_uri", "query")
	if !redirectURI.Required {
		t.Error("redirect_uri must be required")
	}

	codeChallenge := requireParameter(t, authorize, "code_challenge", "query")
	if !codeChallenge.Required {
		t.Error("code_challenge must be required")
	}
	if codeChallenge.Schema["type"] != "string" || codeChallenge.Schema["maxLength"] != 43 {
		t.Errorf("code_challenge schema = %v, want string with S256 43-character length", codeChallenge.Schema)
	}
	codeChallengeMethod := requireParameter(t, authorize, "code_challenge_method", "query")
	if !codeChallengeMethod.Required {
		t.Error("code_challenge_method must be required")
	}
	dpopJKT := requireParameter(t, authorize, "dpop_jkt", "query")
	if dpopJKT.Required || dpopJKT.Schema["minLength"] != 43 || dpopJKT.Schema["maxLength"] != 43 {
		t.Errorf("dpop_jkt schema = %+v, want optional 43-character thumbprint", dpopJKT.Schema)
	}
	methods := requireStringList(t, codeChallengeMethod.Schema, "enum")
	if len(methods) != 1 || methods[0] != "S256" {
		t.Errorf("code_challenge_method enum = %v, want only S256", methods)
	}
	resourceParam := requireParameter(t, authorize, "resource", "query")
	if !resourceParam.Required {
		t.Error("resource/audience must be required")
	}

	authorizePost := requireOperation(t, doc, "/oauth/authorize", "post")
	if authorizePost.RequestBody == nil || !authorizePost.RequestBody.Required {
		t.Fatal("POST /oauth/authorize must require a form request body")
	}
	formMT, ok := authorizePost.RequestBody.Content["application/x-www-form-urlencoded"]
	if !ok {
		t.Fatal("POST /oauth/authorize must accept application/x-www-form-urlencoded")
	}
	forms, _ := formMT.Schema["oneOf"].([]any)
	if len(forms) != 2 {
		t.Fatalf("POST /oauth/authorize accepts %d forms, want the password form and the company login form", len(forms))
	}
	authorizeRequest := requireSchemaRef(t, doc, forms[0].(map[string]any), "#/components/schemas/AuthorizeRequest")
	companyDecision := requireSchemaRef(t, doc, forms[1].(map[string]any), "#/components/schemas/CompanyDecision")
	requireContainsAll(t, "CompanyDecision.required", requireStringList(t, companyDecision, "required"), "ticket", "decision")
	requireOperation(t, doc, "/oauth/callback", "get")
	requireContainsAll(t, "AuthorizeRequest.required",
		requireStringList(t, authorizeRequest, "required"),
		"response_type", "client_id", "redirect_uri", "resource", "code_challenge", "code_challenge_method",
	)
	if got := schemaProperty(t, authorizeRequest, "code_challenge_method")["enum"]; fmt.Sprint(got) != "[S256]" {
		t.Errorf("AuthorizeRequest.code_challenge_method.enum = %v, want [S256]", got)
	}
	if got := schemaProperty(t, authorizeRequest, "resource")["format"]; got != "uri" {
		t.Errorf("AuthorizeRequest.resource.format = %v, want uri", got)
	}

	if _, ok := authorize.Responses["200"].Content["text/html"]; !ok {
		t.Error("authorize must define a 200 HTML consent page")
	}
	for _, status := range []string{"303", "403", "429"} {
		if _, ok := authorizePost.Responses[status]; !ok {
			t.Errorf("POST authorize must define a %s response", status)
		}
	}
	requireProblemResponse(t, authorize, "400")
	requireProblemResponse(t, authorize, "500")
	requireProblemResponse(t, authorizePost, "400")
	requireProblemResponse(t, authorizePost, "500")
}

func TestOAuthTokenAndRevocationContract(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)

	token := requireOperation(t, doc, "/oauth/token", "post")
	if token.RequestBody == nil || !token.RequestBody.Required {
		t.Fatal("token endpoint must have a required request body")
	}
	tokenMT, ok := token.RequestBody.Content["application/x-www-form-urlencoded"]
	if !ok {
		t.Fatal("token endpoint must accept application/x-www-form-urlencoded")
	}
	grantRefs := schemaListRefs(t, tokenMT.Schema, "oneOf")
	wantRefs := map[string]bool{
		"#/components/schemas/AuthorizationCodeGrant": true,
		"#/components/schemas/RefreshTokenGrant":      true,
		"#/components/schemas/CompanyAccessGrant":     true,
	}
	if len(grantRefs) != len(wantRefs) {
		t.Fatalf("token grant oneOf = %v, want authorization_code, refresh_token and company access grants", grantRefs)
	}
	for _, ref := range grantRefs {
		if !wantRefs[ref] {
			t.Errorf("unexpected token grant schema ref %q", ref)
		}
	}

	authCode := doc.Components.Schemas["AuthorizationCodeGrant"]
	if authCode == nil {
		t.Fatal("AuthorizationCodeGrant schema is missing")
	}
	requireContainsAll(t, "AuthorizationCodeGrant.required",
		requireStringList(t, authCode, "required"),
		"grant_type", "code", "client_id", "redirect_uri", "code_verifier",
	)
	if got := schemaProperty(t, authCode, "grant_type")["const"]; got != "authorization_code" {
		t.Errorf("AuthorizationCodeGrant.grant_type.const = %v, want authorization_code", got)
	}
	verifier := schemaProperty(t, authCode, "code_verifier")
	if verifier["minLength"] != 43 || verifier["maxLength"] != 128 {
		t.Errorf("code_verifier length bounds = %v..%v, want 43..128", verifier["minLength"], verifier["maxLength"])
	}

	refreshGrant := doc.Components.Schemas["RefreshTokenGrant"]
	if refreshGrant == nil {
		t.Fatal("RefreshTokenGrant schema is missing")
	}
	requireContainsAll(t, "RefreshTokenGrant.required",
		requireStringList(t, refreshGrant, "required"),
		"grant_type", "refresh_token", "client_id",
	)
	if got := schemaProperty(t, refreshGrant, "grant_type")["const"]; got != "refresh_token" {
		t.Errorf("RefreshTokenGrant.grant_type.const = %v, want refresh_token", got)
	}

	companyGrant := doc.Components.Schemas["CompanyAccessGrant"]
	if companyGrant == nil {
		t.Fatal("CompanyAccessGrant schema is missing")
	}
	requireContainsAll(t, "CompanyAccessGrant.required", requireStringList(t, companyGrant, "required"), "grant_type", "assertion")
	if got := schemaProperty(t, companyGrant, "grant_type")["const"]; got != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("CompanyAccessGrant.grant_type.const = %v, want jwt-bearer", got)
	}

	tokenResponse := requireResponseSchema(t, token, "200", "application/json")
	tokenResponseSchema := requireSchemaRef(t, doc, tokenResponse, "#/components/schemas/TokenResponse")
	requireContainsAll(t, "TokenResponse.required",
		requireStringList(t, tokenResponseSchema, "required"),
		"access_token", "token_type", "expires_in", "scope", // company access has no refresh_token
	)
	if got := strings.Join(requireStringList(t, schemaProperty(t, tokenResponseSchema, "token_type"), "enum"), ","); got != "Bearer,DPoP" {
		t.Errorf("TokenResponse.token_type.enum = %q, want Bearer,DPoP", got)
	}
	dpopHeader := requireParameter(t, token, "DPoP", "header")
	if dpopHeader.Required {
		t.Error("DPoP header must be optional on the token endpoint")
	}
	requireProblemResponse(t, token, "400")
	requireProblemResponse(t, token, "401")
	requireProblemResponse(t, token, "429")
	requireProblemResponse(t, token, "500")
	requireProblemResponse(t, token, "503")

	revoke := requireOperation(t, doc, "/oauth/revoke", "post")
	if revoke.RequestBody == nil || !revoke.RequestBody.Required {
		t.Fatal("revoke endpoint must have a required request body")
	}
	revokeMT, ok := revoke.RequestBody.Content["application/x-www-form-urlencoded"]
	if !ok {
		t.Fatal("revoke endpoint must accept application/x-www-form-urlencoded")
	}
	revokeSchema := requireSchemaRef(t, doc, revokeMT.Schema, "#/components/schemas/TokenRevocationRequest")
	requireContainsAll(t, "TokenRevocationRequest.required",
		requireStringList(t, revokeSchema, "required"),
		"token", "client_id",
	)
	requireProblemResponse(t, revoke, "400")
	if _, ok := revoke.Responses["200"]; !ok {
		t.Error("revoke must define a 200 response that does not disclose token state")
	}
}

func TestMCPProxyContract(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)
	mcp := requireOperation(t, doc, "/mcp", "post")

	bearerSecured := false
	for _, requirement := range mcp.Security {
		if scopes, ok := requirement["bearerAuth"]; ok && len(scopes) == 0 {
			bearerSecured = true
		}
	}
	if !bearerSecured {
		t.Error("/mcp must require the bearerAuth security scheme with no scopes")
	}
	dpopSecured := false
	for _, requirement := range mcp.Security {
		if scopes, ok := requirement["dpopAuth"]; ok && len(scopes) == 0 {
			dpopSecured = true
		}
	}
	if !dpopSecured {
		t.Error("/mcp must accept the dpopAuth security scheme with no scopes")
	}
	if parameter := requireParameter(t, mcp, "DPoP", "header"); parameter.Required {
		t.Error("DPoP header on /mcp must be optional for unbound tokens")
	}

	if mcp.RequestBody == nil || !mcp.RequestBody.Required {
		t.Fatal("/mcp must require a JSON request body")
	}
	mcpMT, ok := mcp.RequestBody.Content["application/json"]
	if !ok {
		t.Fatal("/mcp must accept application/json")
	}
	requestSchema := requireSchemaRef(t, doc, mcpMT.Schema, "#/components/schemas/JsonRpcRequest")
	requireContainsAll(t, "JsonRpcRequest.required",
		requireStringList(t, requestSchema, "required"),
		"jsonrpc", "method",
	)
	if got := schemaProperty(t, requestSchema, "jsonrpc")["const"]; got != "2.0" {
		t.Errorf("JsonRpcRequest.jsonrpc.const = %v, want 2.0", got)
	}
	params := schemaProperty(t, requestSchema, "params")
	if params["type"] != "object" {
		t.Errorf("JsonRpcRequest.params.type = %v, want object", params["type"])
	}

	responseSchema := requireResponseSchema(t, mcp, "200", "application/json")
	responseRefs := schemaListRefs(t, responseSchema, "oneOf")
	wantResponseRefs := map[string]bool{
		"#/components/schemas/JsonRpcSuccessResponse": true,
		"#/components/schemas/JsonRpcErrorResponse":   true,
	}
	if len(responseRefs) != len(wantResponseRefs) {
		t.Fatalf("MCP 200 response oneOf = %v, want JSON-RPC success and error responses", responseRefs)
	}
	for _, ref := range responseRefs {
		if !wantResponseRefs[ref] {
			t.Errorf("unexpected MCP response schema ref %q", ref)
		}
	}

	success := doc.Components.Schemas["JsonRpcSuccessResponse"]
	requireContainsAll(t, "JsonRpcSuccessResponse.required",
		requireStringList(t, success, "required"),
		"jsonrpc", "id", "result",
	)
	errorResponse := doc.Components.Schemas["JsonRpcErrorResponse"]
	requireContainsAll(t, "JsonRpcErrorResponse.required",
		requireStringList(t, errorResponse, "required"),
		"jsonrpc", "id", "error",
	)
	jsonRPCError := doc.Components.Schemas["JsonRpcError"]
	requireContainsAll(t, "JsonRpcError.required",
		requireStringList(t, jsonRPCError, "required"),
		"code", "message",
	)

	for _, status := range []string{"400", "404"} {
		requireSchemaRef(t, doc, requireResponseSchema(t, mcp, status, "application/json"), "#/components/schemas/JsonRpcErrorResponse")
	}
	for _, name := range []string{"Mcp-Session-Id", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		requireParameter(t, mcp, name, "header")
	}
	if _, ok := mcp.Responses["202"]; !ok {
		t.Error("/mcp must define 202 for JSON-RPC notifications")
	}
	for _, status := range []string{"400", "401", "403", "413", "429", "500", "502", "503", "504"} {
		requireProblemResponse(t, mcp, status)
	}
}

func TestOperationalEndpointsAndProblemContract(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)

	health := requireOperation(t, doc, "/healthz", "get")
	healthSchema := requireSchemaRef(t, doc, requireResponseSchema(t, health, "200", "application/json"), "#/components/schemas/HealthStatus")
	if got := schemaProperty(t, healthSchema, "status")["const"]; got != "ok" {
		t.Errorf("HealthStatus.status.const = %v, want ok", got)
	}

	ready := requireOperation(t, doc, "/readyz", "get")
	readySchema := requireSchemaRef(t, doc, requireResponseSchema(t, ready, "200", "application/json"), "#/components/schemas/ReadinessStatus")
	states := requireStringList(t, schemaProperty(t, readySchema, "status"), "enum")
	if strings.Join(states, ",") != "ready,not_ready" {
		t.Errorf("ReadinessStatus.status.enum = %v, want ready,not_ready", states)
	}
	requireResponseSchema(t, ready, "503", "application/json")

	metrics := requireOperation(t, doc, "/metrics", "get")
	metricsSchema := requireResponseSchema(t, metrics, "200", "text/plain")
	if metricsSchema["type"] != "string" {
		t.Errorf("/metrics 200 schema type = %v, want string", metricsSchema["type"])
	}

	problem := doc.Components.Schemas["Problem"]
	if problem == nil {
		t.Fatal("Problem schema is missing")
	}
	requireContainsAll(t, "Problem.required",
		requireStringList(t, problem, "required"),
		"type", "title", "status",
	)
	for _, property := range []string{"type", "title", "status", "detail", "instance", "error"} {
		_ = schemaProperty(t, problem, property)
	}
	if problem["additionalProperties"] != true {
		t.Errorf("Problem.additionalProperties = %v, want true for RFC 9457 extension members", problem["additionalProperties"])
	}
}

func TestOpenAPILocalReferencesResolve(t *testing.T) {
	t.Parallel()

	var root any
	if err := yaml.Unmarshal(readFixture(t, "api/openapi.yaml"), &root); err != nil {
		t.Fatalf("yaml.Unmarshal(openapi.yaml): %v", err)
	}
	normalized, err := normalizeYAMLValue(root)
	if err != nil {
		t.Fatalf("normalize openapi.yaml: %v", err)
	}
	root = normalized

	refs := make(map[string]struct{})
	collectRefs(root, refs)
	if len(refs) == 0 {
		t.Fatal("OpenAPI document has no $ref entries")
	}
	for ref := range refs {
		if !strings.HasPrefix(ref, "#/") {
			t.Errorf("OpenAPI contains non-local reference %q", ref)
			continue
		}
		if !jsonPointerExists(root, ref) {
			t.Errorf("OpenAPI reference %q does not resolve", ref)
		}
	}
}

func collectRefs(node any, refs map[string]struct{}) {
	switch value := node.(type) {
	case map[string]any:
		for key, child := range value {
			if key == "$ref" {
				if ref, ok := child.(string); ok {
					refs[ref] = struct{}{}
				}
			}
			collectRefs(child, refs)
		}
	case []any:
		for _, child := range value {
			collectRefs(child, refs)
		}
	}
}

func jsonPointerExists(root any, ref string) bool {
	pointer := strings.TrimPrefix(ref, "#/")
	current := root
	for _, rawToken := range strings.Split(pointer, "/") {
		token := strings.ReplaceAll(strings.ReplaceAll(rawToken, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return false
			}
			current = next
		case []any:
			var index int
			if _, err := fmt.Sscanf(token, "%d", &index); err != nil || index < 0 || index >= len(node) {
				return false
			}
			current = node[index]
		default:
			return false
		}
	}
	return true
}

func compilePolicySchema(t *testing.T) (*jsonschema.Schema, map[string]any) {
	t.Helper()

	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFixture(t, "schemas/mcp-tool-policy.schema.json")))
	if err != nil {
		t.Fatalf("parse policy JSON Schema: %v", err)
	}
	schemaObject, ok := schemaDoc.(map[string]any)
	if !ok {
		t.Fatalf("policy JSON Schema root has type %T, want object", schemaDoc)
	}

	compiler := jsonschema.NewCompiler()
	const resource = "mcp-tool-policy.schema.json"
	if err := compiler.AddResource(resource, schemaDoc); err != nil {
		t.Fatalf("add policy JSON Schema resource: %v", err)
	}
	schema, err := compiler.Compile(resource)
	if err != nil {
		t.Fatalf("compile policy JSON Schema: %v", err)
	}
	return schema, schemaObject
}

func validatePolicyJSON(schema *jsonschema.Schema, raw []byte) error {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("parse policy JSON: %w", err)
	}
	return schema.Validate(document)
}

func TestPolicySchemaValidatesExample(t *testing.T) {
	t.Parallel()

	schema, schemaObject := compilePolicySchema(t)
	if got := schemaObject["$schema"]; got != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("$schema = %v, want Draft 2020-12", got)
	}

	example := readFixture(t, "configs/policy.example.json")
	if err := validatePolicyJSON(schema, example); err != nil {
		t.Fatalf("policy.example.json failed schema validation: %v", err)
	}

	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(example))
	if err != nil {
		t.Fatalf("parse policy example: %v", err)
	}
	policy, ok := document.(map[string]any)
	if !ok {
		t.Fatalf("policy example root has type %T, want object", document)
	}
	agents, ok := policy["agents"].([]any)
	if !ok || len(agents) == 0 {
		t.Fatal("policy example must define at least one agent")
	}
	for _, rawAgent := range agents {
		agent, ok := rawAgent.(map[string]any)
		if !ok {
			t.Fatalf("policy agent has type %T, want object", rawAgent)
		}
		id, _ := agent["id"].(string)
		subject, _ := agent["subject"].(string)
		if subject != "agent:"+id {
			t.Errorf("agent %q has subject %q, want %q", id, subject, "agent:"+id)
		}
	}
}

func TestPolicySchemaRejectsInvalidPolicies(t *testing.T) {
	t.Parallel()

	schema, _ := compilePolicySchema(t)
	example := readFixture(t, "configs/policy.example.json")

	objectAt := func(t *testing.T, parent map[string]any, key string) map[string]any {
		t.Helper()
		value, ok := parent[key].(map[string]any)
		if !ok {
			t.Fatalf("policy key %q is not an object", key)
		}
		return value
	}
	arrayAt := func(t *testing.T, parent map[string]any, key string) []any {
		t.Helper()
		value, ok := parent[key].([]any)
		if !ok {
			t.Fatalf("policy key %q is not an array", key)
		}
		return value
	}
	firstObject := func(t *testing.T, items []any) map[string]any {
		t.Helper()
		if len(items) == 0 {
			t.Fatal("policy array is empty")
		}
		value, ok := items[0].(map[string]any)
		if !ok {
			t.Fatalf("policy array item has type %T, want object", items[0])
		}
		return value
	}

	tests := []struct {
		name   string
		mutate func(t *testing.T, policy map[string]any)
	}{
		{
			name: "unknown top-level property",
			mutate: func(_ *testing.T, policy map[string]any) {
				policy["unexpected"] = true
			},
		},
		{
			name: "missing tools",
			mutate: func(_ *testing.T, policy map[string]any) {
				delete(policy, "tools")
			},
		},
		{
			name: "subject is not in agent id form",
			mutate: func(t *testing.T, policy map[string]any) {
				agent := firstObject(t, arrayAt(t, policy, "agents"))
				agent["subject"] = "user:not-an-agent"
			},
		},
		{
			name: "unsupported rule effect",
			mutate: func(t *testing.T, policy map[string]any) {
				tool := objectAt(t, objectAt(t, policy, "tools"), "tickets.read")
				rule := firstObject(t, arrayAt(t, tool, "rules"))
				rule["effect"] = "permit"
			},
		},
		{
			name: "condition supplies both value and valueFrom",
			mutate: func(t *testing.T, policy map[string]any) {
				tool := objectAt(t, objectAt(t, policy, "tools"), "tickets.read")
				rule := firstObject(t, arrayAt(t, tool, "rules"))
				rule["when"] = map[string]any{
					"all": []any{
						map[string]any{
							"attribute": "agent.attributes.tenant",
							"operator":  "equals",
							"value":     "acme-dev",
							"valueFrom": "arguments.tenant",
						},
					},
				}
			},
		},
		{
			name: "unsupported redaction strategy",
			mutate: func(t *testing.T, policy map[string]any) {
				tool := objectAt(t, objectAt(t, policy, "tools"), "tickets.read")
				redaction := firstObject(t, arrayAt(t, tool, "redaction"))
				redaction["strategy"] = "encrypt"
			},
		},
		{
			name: "rate limit requests below minimum",
			mutate: func(t *testing.T, policy map[string]any) {
				tool := objectAt(t, objectAt(t, policy, "tools"), "tickets.read")
				rateLimit := objectAt(t, tool, "rateLimit")
				rateLimit["requests"] = 0
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			document, err := jsonschema.UnmarshalJSON(bytes.NewReader(example))
			if err != nil {
				t.Fatalf("parse policy example: %v", err)
			}
			policy, ok := document.(map[string]any)
			if !ok {
				t.Fatalf("policy example root has type %T, want object", document)
			}
			test.mutate(t, policy)

			mutated, err := json.Marshal(policy)
			if err != nil {
				t.Fatalf("marshal mutated policy: %v", err)
			}
			if err := validatePolicyJSON(schema, mutated); err == nil {
				t.Fatal("invalid policy unexpectedly passed schema validation")
			}
		})
	}
}
