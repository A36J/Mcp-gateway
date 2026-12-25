package profiles

import (
	"context"
	"errors"

	"github.com/maximhq/bifrost/core/schemas"
)

// A subscription key says who is calling while the person's own Claude or
// ChatGPT login pays: their allowed models, tools, guardrails and logging
// apply, our budgets and rate limits don't. It must never open a provider
// key the gateway holds, or it would be a way around those limits. Two
// things keep it so, independently:
//
//   - the caller's permits name no provider key, so key selection has none
//     to choose from whatever route the request takes;
//   - every attempt, fallbacks included, is refused unless the route has
//     taken the caller's own login as the provider credential.

var errOwnLoginOnly = errors.New("this key only works together with your own Claude or ChatGPT login, and this request did not carry one the provider accepts")

// closeProviderKeys leaves the request no provider key to select.
func closeProviderKeys(ctx *schemas.BifrostContext) {
	ctx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{})
}

// ownLoginProviders keeps the providers whose logins the gateway forwards,
// without their keys.
func ownLoginProviders(in []schemas.ProviderPermit) []schemas.ProviderPermit {
	var out []schemas.ProviderPermit
	for _, p := range in {
		if p.Provider == string(schemas.Anthropic) || p.Provider == string(schemas.OpenAI) {
			p.KeyIDs = schemas.WhiteList{}
			out = append(out, p)
		}
	}
	return out
}

// checkOwnLogin refuses an attempt that isn't made with the caller's login.
// SkipKeySelection is set only by the routes that recognised one, and
// plugins can't write it. No provider is a tool call, which reaches none.
func checkOwnLogin(ctx *schemas.BifrostContext, provider schemas.ModelProvider) error {
	if provider == "" {
		return nil
	}
	own, _ := ctx.Value(schemas.BifrostContextKeySkipKeySelection).(bool)
	_, direct := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
	if !own || direct || (provider != schemas.Anthropic && provider != schemas.OpenAI) {
		return errOwnLoginOnly
	}
	return nil
}

// IsOwnLoginKey reports whether value is a subscription key.
func (s *Store) IsOwnLoginKey(ctx context.Context, value string) bool {
	vk, ok := s.GetVirtualKey(ctx, value)
	return ok && vk != nil && s.Index.Get(ctx).OwnLogin[vk.ID]
}

// EndedKey is the refusal of a key that is switched off or has expired, in
// governance's words, "" for one that may be used or doesn't exist. known
// reports whether value is a key at all.
func (s *Store) EndedKey(ctx context.Context, value string) (refusal string, known bool) {
	vk, ok := s.GetVirtualKey(ctx, value)
	switch {
	case !ok || vk == nil:
		return "", false
	case !vk.Active:
		return "virtual key is inactive", true
	case vk.IsExpiredAt(s.now()):
		return "virtual key has expired", true
	}
	return "", true
}

// ErrOwnLoginOnly is the refusal of a subscription key without a login.
func ErrOwnLoginOnly() string { return errOwnLoginOnly.Error() }
