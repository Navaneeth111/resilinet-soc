import { Fragment } from "react";

interface CitationTextProps {
  text: string;
  className?: string;
}

const CITATION_TOKEN_PATTERN = /(\[[a-zA-Z0-9_.-]+:[^\s\]]+\])/g;
const EXACT_CITATION_TOKEN_PATTERN = /^\[[a-zA-Z0-9_.-]+:[^\s\]]+\]$/;

/**
 * Renders report text safely as React JSX text nodes while visually highlighting
 * `[source:id]` citation tags verbatim without HTML injection.
 */
export function CitationText({ text, className }: CitationTextProps) {
  if (!text) {
    return null;
  }

  const segments = text.split(CITATION_TOKEN_PATTERN);

  return (
    <span className={className}>
      {segments.map((segment, index) => {
        if (EXACT_CITATION_TOKEN_PATTERN.test(segment)) {
          return (
            <code
              key={`${segment}-${index}`}
              className="mx-0.5 inline-block rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-sky-300"
            >
              {segment}
            </code>
          );
        }
        return <Fragment key={index}>{segment}</Fragment>;
      })}
    </span>
  );
}
