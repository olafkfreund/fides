package ai

import (
	"context"
	"testing"
)

type fakeLLM struct{}

func (fakeLLM) EvaluateAttestation(context.Context, string, string, string) (string, int, error) {
	return "", 0, nil
}
func (fakeLLM) GeneratePolicy(context.Context, string, string) (string, error) { return "", nil }
func (fakeLLM) Chat(context.Context, []ChatMessage, string) (string, error)    { return "", nil }

func TestDescribe(t *testing.T) {
	cases := []struct {
		c               LLMClient
		provider, model string
	}{
		{NewOllamaClient("http://x", "qwen3:8b"), "ollama", "qwen3:8b"},
		{NewLlamaCppClient("http://x"), "llamacpp", ""},
		{NewGeminiClient("k", "gemini-2.5-pro"), "gemini", "gemini-2.5-pro"},
		{fakeLLM{}, "unknown", ""},
	}
	for _, c := range cases {
		p, m := Describe(c.c)
		if p != c.provider || m != c.model {
			t.Errorf("Describe(%T) = %q, %q; want %q, %q", c.c, p, m, c.provider, c.model)
		}
	}
}
