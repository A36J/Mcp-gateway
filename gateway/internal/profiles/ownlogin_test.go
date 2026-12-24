package profiles

import (
	"context"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestOwnLogin(t *testing.T) {
	ps := ownLoginProviders([]schemas.ProviderPermit{
		{Provider: "anthropic", AllowedModels: schemas.WhiteList{"claude-a"}, KeyIDs: schemas.WhiteList{"*"}},
		{Provider: "bedrock", KeyIDs: schemas.WhiteList{"*"}}, {Provider: "openai", KeyIDs: schemas.WhiteList{"k1"}}})
	if len(ps) != 2 || len(ps[0].KeyIDs) != 0 || len(ps[1].KeyIDs) != 0 || !ps[0].AllowedModels.IsAllowed("claude-a") {
		t.Errorf("permits: %+v", ps)
	}

	for _, c := range []struct {
		name     string
		login    bool
		direct   bool
		provider schemas.ModelProvider
		ok       bool
	}{
		{"claude login", true, false, schemas.Anthropic, true},
		{"chatgpt login", true, false, schemas.OpenAI, true},
		{"no login", false, false, schemas.Anthropic, false},
		{"fallback elsewhere", true, false, schemas.Bedrock, false},
		{"custom provider", true, false, "my-claude", false},
		{"a raw provider key", true, true, schemas.Anthropic, false},
		{"tool call", false, false, "", true},
	} {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if c.login {
			ctx.SetValue(schemas.BifrostContextKeySkipKeySelection, true)
		}
		if c.direct {
			ctx.SetValue(schemas.BifrostContextKeyDirectKey, schemas.Key{ID: "x"})
		}
		if err := checkOwnLogin(ctx, c.provider); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
