// Lets a conversation go on after a guardrail in the gateway has blocked something in it.
//
// Pi sends the whole conversation with each prompt, so the blocked text would get every later
// prompt refused too. This leaves out what was added since the last good answer.
//
// The conversation itself says where that is needed: the failed answer becomes a normal one, a
// note with the gateway's reason. It can't stay a failure: Omnigent then starts Pi again and
// sends it the conversation as a single text, without the failed answer.
//
// The blocked text can also be in the model's last answer, which no rule had checked as part of a
// request yet. Then the next prompt is blocked as well, and that answer is left out too.

import {
  anthropicMessagesApi,
  createAssistantMessageEventStream,
} from "@earendil-works/pi-ai/compat";

// What the model gets in place of a blocked message.
const LEFT_OUT = "[Left out: the gateway blocked this message.]";
// The ends of the notes. The model never gets a note, so it can't repeat one.
const PROMPT_NOTE = "Your message was left out of the conversation. You can send another one.";
const TOOL_NOTE = "A tool's result was left out of the conversation. You can send another message.";
// After a second block in a row.
const ANSWER_NOTE =
  "Your message was left out, and now the model's last answer too, in case that was the cause. " +
  "If your message was harmless, send it again.";
// After a third one.
const NEW_NOTE =
  "Your message was left out, but something earlier may still be blocked. Start over with /new.";
const NOTES = [PROMPT_NOTE, TOOL_NOTE, ANSWER_NOTE, NEW_NOTE];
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
  let nextNote; // For a block of the next request. None for a request that makes a summary.

  pi.on("context", ({ messages }) => {
    const { kept, promptNote } = leaveOut(messages);
    nextNote = promptNote;
    return { messages: kept.filter(Boolean) };
  });

  pi.on("session_start", (_event, { model }) => {
    if (model?.api !== "anthropic-messages") return;
    pi.registerProvider(model.provider, {
      api: model.api,
      streamSimple: (...request) => {
        const note = nextNote;
        nextNote = undefined;
        if (note) return streamWithNote(note, ...request);
        return anthropicMessagesApi().streamSimple(...request);
      },
    });
  });

  // Pi makes a summary from the messages as they are stored, without the "context" event.
  pi.on("session_before_compact", ({ branchEntries, preparation }) => {
    nextNote = undefined; // Still set if the last prompt was stopped before it was sent.
    const stored = branchEntries.flatMap((e) => (e.type === "message" ? [e.message] : []));
    const { kept } = leaveOut(stored);
    const replacements = new Map(stored.map((message, i) => [message, kept[i]]));
    for (const list of [preparation.messagesToSummarize, preparation.turnPrefixMessages]) {
      const cleaned = list.map((m) => (replacements.has(m) ? replacements.get(m) : m));
      list.splice(0, list.length, ...cleaned.filter(Boolean));
    }
  });
}

/** Pi's own request to the model, with a note as the answer if a guardrail blocks the request. */
function streamWithNote(promptNote, model, context, options) {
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
        answer(stream, event.error, `${reason}\n\n${byTool ? TOOL_NOTE : promptNote}`);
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

/**
 * The messages without the blocked text, in the same places, with undefined for a note.
 * Also the note for the next prompt, if that is blocked.
 */
function leaveOut(messages) {
  const parts = messages.map((message) => replayParts(message) ?? [message]);
  const all = parts.flat();
  const result = new Map(all.map((message) => [message, message]));
  let added = 0; // Where the messages since the last answer or note start.
  let answer; // The last good one.
  let note; // The last one since that answer.
  all.forEach((message, i) => {
    if (message.role !== "assistant") return;
    if (message.stopReason === "error" || message.stopReason === "aborted") return;
    note = noteIn(message);
    if (note) {
      result.set(message, undefined);
      // Omnigent's single text has no tool results, so nothing there was blocked.
      if (note !== TOOL_NOTE || !message.fromReplay) {
        let from = added;
        if (from === i && message.fromReplay) {
          // Sent during an answer. Omnigent stores such a message before that answer.
          while (all[from - 1]?.role === "assistant") from--;
          while (all[from - 1]?.role === "user") from--;
        }
        for (const blocked of all.slice(from, i)) result.set(blocked, withoutText(blocked));
      }
      if (note === ANSWER_NOTE && answer) result.set(answer, withoutAnswer(answer));
    } else {
      answer = message;
    }
    added = i + 1;
  });

  const kept = messages.map((message, i) => {
    if (parts[i][0] === message) return result.get(message);
    return asReplay(message, parts[i].map((part) => result.get(part)).filter(Boolean));
  });
  let promptNote = PROMPT_NOTE;
  if (note && answer) promptNote = ANSWER_NOTE;
  if (note === ANSWER_NOTE || note === NEW_NOTE) promptNote = NEW_NOTE;
  return { kept, promptNote };
}

function noteIn(message) {
  const text = textOf(message);
  return text.startsWith(BLOCKED) ? NOTES.find((note) => text.endsWith(note)) : undefined;
}

function withoutText(message) {
  const content = [{ type: "text", text: LEFT_OUT }];
  if (message.role === "toolResult") return { ...message, content }; // Its call needs a result.
  if (["user", "custom", "bashExecution"].includes(message.role)) {
    return { role: "user", content, timestamp: message.timestamp };
  }
  return message; // Failed answers aren't sent, and a summary was made without blocked text.
}

/** An answer without its text and its tool calls' arguments. The calls' results need the calls. */
function withoutAnswer(message) {
  const calls = message.content.filter((block) => block.type === "toolCall");
  const emptied = calls.map((call) => ({ ...call, arguments: {} }));
  return { ...message, content: [{ type: "text", text: LEFT_OUT }, ...emptied] };
}

/** The messages in a conversation that Omnigent wrote as one text; undefined for other messages. */
function replayParts(message) {
  const text = textOf(message);
  if (message.role !== "user" || !text.startsWith(REPLAY_START) || !text.endsWith(REPLAY_END)) {
    return undefined;
  }
  return text
    .slice(REPLAY_START.length, -REPLAY_END.length)
    .split(/\n(?=(?:user|assistant): )/)
    .flatMap((line) => {
      const [role] = line.split(": ", 1);
      const said = line.slice(role.length + 2);
      // Omnigent joins the texts of one turn, so a note can follow an answer directly.
      const noteStart = said.lastIndexOf(BLOCKED);
      const joined =
        role === "assistant" && noteStart > 0 && NOTES.some((note) => said.endsWith(note));
      const texts = joined ? [said.slice(0, noteStart), said.slice(noteStart)] : [said];
      return texts.map((part) => ({
        role,
        content: [{ type: "text", text: part }],
        fromReplay: true,
      }));
    });
}

function asReplay(message, parts) {
  const lines = parts.map((part) => `${part.role}: ${textOf(part)}`);
  const text = REPLAY_START + lines.join("\n") + REPLAY_END;
  return { ...message, content: [{ type: "text", text }] };
}

function textOf({ content }) {
  if (typeof content === "string") return content;
  return (content ?? []).map((block) => block.text ?? "").join("");
}
