"use client";

import DOMPurify from "dompurify";
import { marked } from "marked";

type Props = {
  role: "user" | "assistant";
  content: string;
};

export function ChatMessage({ role, content }: Props) {
  if (role === "user") {
    return <div className="msg user">{content}</div>;
  }
  const html = DOMPurify.sanitize(marked.parse(content, { async: false }) as string);
  return <div className="msg assistant" dangerouslySetInnerHTML={{ __html: html }} />;
}
