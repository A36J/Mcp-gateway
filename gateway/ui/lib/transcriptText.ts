// Turns logged messages (chat or responses shape) into plain lines of a
// transcript.
export interface Line {
	role: string;
	text: string;
}

type Obj = Record<string, unknown>;

function contentText(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.map((part: Obj) => {
			const text = part?.text ?? part?.refusal;
			if (typeof text === "string") return text;
			return typeof part?.type === "string" ? `[${part.type}]` : "";
		})
		.filter(Boolean)
		.join("\n");
}

function asText(v: unknown): string {
	return typeof v === "string" ? v : contentText(v) || (v == null ? "" : JSON.stringify(v));
}

function linesOf(message: Obj): Line[] {
	const lines: Line[] = [];
	const type = message.type;
	if (typeof type === "string" && type.endsWith("_output")) return [{ role: "tool result", text: asText(message.output) }];
	if (typeof type === "string" && type.endsWith("_call")) {
		return [{ role: "tool request", text: `${message.name ?? type} ${asText(message.arguments ?? message.input)}`.trim() }];
	}
	const text = contentText(message.content);
	if (text) lines.push({ role: message.role === "tool" ? "tool result" : String(message.role ?? "assistant"), text });
	for (const call of (message.tool_calls as Obj[] | undefined) ?? []) {
		const fn = (call.function ?? {}) as Obj;
		lines.push({ role: "tool request", text: `${fn.name ?? ""} ${asText(fn.arguments)}`.trim() });
	}
	return lines;
}

const fromModel = (m: Obj) =>
	m.role === "assistant" || (typeof m.type === "string" && (m.type.endsWith("_call") || m.type === "reasoning"));

/** What is new in a request, and the answer. Clients resend the whole
 * conversation each time, so only what follows the model's last turn is new. */
export function requestLines(log: Obj): Line[] {
	const chat = (log.input_history as Obj[] | undefined) ?? [];
	const input = chat.length > 0 ? chat : ((log.responses_input_history as Obj[] | undefined) ?? []);
	const last = input.findLastIndex(fromModel);
	const output = [...(log.output_message ? [log.output_message as Obj] : []), ...((log.responses_output as Obj[] | undefined) ?? [])];
	return [...input.slice(last + 1), ...output].flatMap(linesOf);
}