import type { InferenceOutput, InferenceRunner } from "./types.ts";

function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

/**
 * Adapter for llama.rn (GGUF models on React Native iOS/Android).
 * Usage: `const run = gate.wrap(fromLlamaRn(llamaContext));`
 */
export function fromLlamaRn(context: {
  completion: (opts: { prompt: string; n_predict?: number }) => Promise<{
    text: string;
    tokens_evaluated?: number;
    tokens_predicted?: number;
  }>;
}): InferenceRunner {
  return async (prompt: string, maxOutputTokens: number): Promise<InferenceOutput> => {
    const res = await context.completion({
      prompt,
      ...(maxOutputTokens > 0 ? { n_predict: maxOutputTokens } : {}),
    });
    return {
      text: res.text,
      inputTokens: res.tokens_evaluated ?? estimateTokens(prompt),
      outputTokens: res.tokens_predicted ?? estimateTokens(res.text),
    };
  };
}

/**
 * Adapter for Transformers.js / WebLLM / OpenAI-compatible local runners (Ollama, LM Studio, ExecuTorch).
 */
export function fromChatCompletion(
  complete: (prompt: string, maxTokens: number) => Promise<string>
): InferenceRunner {
  return async (prompt: string, maxOutputTokens: number): Promise<InferenceOutput> => {
    const text = await complete(prompt, maxOutputTokens);
    return {
      text,
      inputTokens: estimateTokens(prompt),
      outputTokens: estimateTokens(text),
    };
  };
}

/**
 * Adapter for ONNX Runtime / LiteRT / TFLite / CoreML tensor models where you provide encode + decode.
 */
export function fromTensorModel<TIn, TOut>(opts: {
  encode: (prompt: string) => TIn;
  run: (input: TIn, maxOutputTokens: number) => Promise<TOut> | TOut;
  decode: (output: TOut) => string;
}): InferenceRunner {
  return async (prompt: string, maxOutputTokens: number): Promise<InferenceOutput> => {
    const encoded = opts.encode(prompt);
    const rawOut = await opts.run(encoded, maxOutputTokens);
    const text = opts.decode(rawOut);
    return {
      text,
      inputTokens: estimateTokens(prompt),
      outputTokens: estimateTokens(text),
    };
  };
}
