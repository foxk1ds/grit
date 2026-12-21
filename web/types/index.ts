
export type Role = 'system' | 'user' | 'assistant';

export type MessageStatus = 'streaming' | 'complete' | 'stopped' | 'error';

export interface MessageStats {
  evalCount?: number;
  tokensPerSecond?: number;
  totalDurationMs?: number;
}

export interface Message {
  id: string;
  role: Role;
  content: string;
  createdAt: number;
  thinking?: string;
  model?: string;
  status?: MessageStatus;
  error?: string;
  stats?: MessageStats;
}

export interface ChatSession {
  id: string;
  title: string;
  model: string;
  systemPrompt: string;
  messages: Message[];
  createdAt: number;
  updatedAt: number;
}

export interface OllamaModel {
  name: string;
  size: number;
  modifiedAt?: string;
  family?: string;
  parameterSize?: string;
  quantization?: string;
}

export type ThemeMode = 'light' | 'dark' | 'system';

export type ConnectionState = 'checking' | 'online' | 'offline';

export interface Settings {
  selectedModel: string | null;
  systemPrompt: string;
  theme: ThemeMode;
}

export type ApiErrorCode = 'OLLAMA_UNREACHABLE' | 'MODEL_REQUIRED' | 'BAD_REQUEST' | 'UPSTREAM_ERROR';

export interface ApiErrorBody {
  error: string;
  code: ApiErrorCode;
}

export interface OllamaTagsResponse {
  models?: Array<{
    name: string;
    model?: string;
    modified_at?: string;
    size?: number;
    digest?: string;
    details?: {
      family?: string;
      parameter_size?: string;
      quantization_level?: string;
      format?: string;
    };
  }>;
}

export interface OllamaChatChunk {
  model?: string;
  created_at?: string;
  message?: {
    role?: Role;
    content?: string;
    thinking?: string;
  };
  done?: boolean;
  done_reason?: string;
  error?: string;
  total_duration?: number;
  load_duration?: number;
  prompt_eval_count?: number;
  prompt_eval_duration?: number;
  eval_count?: number;
  eval_duration?: number;
}

export interface ChatRequestBody {
  model: string;
  messages: Array<Pick<Message, 'role' | 'content'>>;
  system?: string;
  options?: Record<string, unknown>;
  numCtx?: number;
}
