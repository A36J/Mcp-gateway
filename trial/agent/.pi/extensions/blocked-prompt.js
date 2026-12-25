// Lets a conversation go on after a guardrail in the gateway has blocked something in it.
//
// Pi sends the whole conversation with each prompt, so the blocked text would get every later
// prompt refused too. This leaves out what was added since the last good answer.
//
// The conversation itself says where that is needed: the failed answer becomes a normal one, a
// note with the gateway's reason. It can't stay a failure: Omnigent then starts Pi again and
// sends it the conversation as a single text, without the failed answer.

import {
  anthropicMessagesApi,
  createAssistantMessageEventStream,
} from "@earendil-works/pi-ai/compat";

// What the model gets in place of a blocked message.
const LEFT_OUT = "[Left out: the gateway blocked this message.]";
// The ends of the notes. The model never gets a note, so it can't repeat one.
const PROMPT_NOTE = "Your message was left out of the conversation, so you can go on.";
const TOOL_NOTE = "A tool's result was left out of the conversation, so you can go on.";
// Not a note: nothing is left out when the answer was blocked.
const ANSWER_ADVICE = "The model's answer was blocked, not your message. You can go on.";

// The gateway sends a block as an ordinary invalid_request_error. Only the text tells, and
// whether it asked a provider: a provider's own error could have the same text.
const BLOCKED = "Blocked by guardrail";
// The gateway names the provider here once it has asked one.
const ASKED_PROVIDER = "x-bifrost-routing-info-provider";

// How Omnigent writes a conversation as one text (_build_pi_prompt in its pi_executor.py).
const REPLAY_START = "Conversation so far:\n";
const REPLAY_END =
  "\n\nRespond to the latest user message, using the conversation above as context.";

export default function (pi) {
  let inConversation = false; // Not so for a request that makes a summary.

  pi.on("context", ({ messages }) => {
    inConversation = true;
    return { messages: leaveOut(messages).filter(Boolean) };
  });

  pi.on("session_start", (_event, { model }) => {
    if (model?.api !== "anthropic-messages") return;
    pi.registerProvider(model.provider, {
      api: model.api,
      streamSimple: (...request) => {
        const stream = inConversation ? streamWithNote : anthropicMessagesApi().streamSimple;
        inConversation = false;
        return stream(...request);
      },
    });
  });

  // Pi makes a summary from the messages as they are stored, without the "context" event.
  pi.on("session_before_compact", ({ branchEntries, preparation }) => {
    const stored = branchEntries.flatMap((e) => (e.type === "message" ? [e.message] : []));
    const cleaned = leaveOut(stored);
    const replacements = new Map(stored.map((message, i) => [message, cleaned[i]]));
    for (const list of [preparation.messagesToSummarize, preparation.turnPrefixMessages]) {
      const kept = list.map((m) => (replacements.has(m) ? replacements.get(m) : m));
      list.splice(0, list.length, ...kept.filter(Boolean));
    }
  });
}

/** Pi's own request to the model, with a note as the answer if a guardrail blocks the request. */
function streamWithNote(model, context, options) {
  let modelAsked = false;
  const onResponse = (response, ...rest) => {
    modelAsked = response.status === 200 || ASKED_PROVIDER in response.headers;
    return options?.onResponse?.(response, ...rest);
  };
  const events = anthropicMessagesApi().streamSimple(model, context, { ...options, onResponse });
  const stream = createAssistantMessageEventStream();
  (async () => {
    for await (const event of events) {
      const reason = event.type === "error" && blockReason(event.error.errorMessage);
      if (reason && !modelAsked) {
        const byTool = context.messages.at(-1)?.role === "toolResult";
        answer(stream, event.error, `${reason}\n\n${byTool ? TOOL_NOTE : PROMPT_NOTE}`);
        return;
      }
      if (reason) event.error.errorMessage = `${reason}\n${ANSWER_ADVICE}`;
      stream.push(event);
    }
    stream.end();
  })();
  return stream;
}

/** End the stream with ``text`` as a normal answer. Omnigent only shows text that is streamed. */
function answer(stream, { errorMessage, ...failed }, text) {
  const message = { ...failed, stopReason: "stop", content: [{ type: "text", text }] };
  const at = { contentIndex: 0, partial: message };
  stream.push({ type: "start", partial: message });
  stream.push({ type: "text_start", ...at });
  stream.push({ type: "text_delta", delta: text, ...at });
  stream.push({ type: "text_end", content: text, ...at });
  stream.push({ type: "done", reason: "stop", message });
  stream.end();
}

/** The gateway's reason if this error is a guardrail's block. */
function blockReason(errorMessage) {
  try {
    // "400 {...}", or only the JSON when the error came during the answer.
    const { message } = JSON.parse(errorMessage.replace(/^\d+ /, "")).error;
    return message.startsWith(BLOCKED) ? message : undefined;
  } catch {
    return undefined; // Another kind of error.
  }
}

/** The messages without the blocked ones' text, in the same places. A note becomes null. */
function leaveOut(messages) {
  const result = messages.map((message) => editReplay(message) ?? message);
  let added = 0; // Where the messages since the last good answer start.
  messages.forEach((message, i) => {
    if (message.role !== "assistant") return;
    if (message.stopReason === "error" || message.stopReason === "aborted") return;
    const text = textOf(message);
    const isNote = (end) => text.startsWith(BLOCKED) && text.endsWith(end);
    if (isNote(PROMPT_NOTE) || isNote(TOOL_NOTE)) {
      result[i] = null;
      // Omnigent's single text has no tool results, so nothing there was blocked.
      const end = isNote(TOOL_NOTE) && message.fromReplay ? added : i;
      for (let j = added; j < end; j++) result[j] = withoutText(result[j]);
    }
    added = i + 1;
  });
  return result;
}

function withoutText(message) {
  const content = [{ type: "text", text: LEFT_OUT }];
  if (message.role === "toolResult") return { ...message, content }; // Its call needs a result.
  if (["user", "custom", "bashExecution"].includes(message.role)) {
    const { timestamp } = message;
    return editReplay(message, true) ?? { role: "user", content, timestamp };
  }
  return message; // Failed answers aren't sent, and a summary was made without blocked text.
}

/** The same for a conversation that Omnigent wrote as one text; undefined for other messages. */
function editReplay(message, endIsBlocked = false) {
  const text = textOf(message);
  if (message.role !== "user" || !text.startsWith(REPLAY_START) || !text.endsWith(REPLAY_END)) {
    return undefined;
  }
  const messages = text
    .slice(REPLAY_START.length, -REPLAY_END.length)
    .split(/\n(?=(?:user|assistant): )/)
    .map((part) => {
      const [role] = part.split(": ", 1);
      return { role, content: part.slice(role.length + 2), fromReplay: true };
    });
  if (endIsBlocked) messages.push({ role: "assistant", content: `${BLOCKED} ${PROMPT_NOTE}` });
  const lines = leaveOut(messages)
    .filter(Boolean)
    .map((m) => `${m.role}: ${textOf(m)}`);
  const edited = REPLAY_START + lines.join("\n") + REPLAY_END;
  return { ...message, content: [{ type: "text", text: edited }] };
}

function textOf({ content }) {
  if (typeof content === "string") return content;
  return (content ?? []).map((block) => block.text ?? "").join("");
}
