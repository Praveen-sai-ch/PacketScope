import { HelpCircle } from "lucide-react";
import { GLOSSARY } from "../../utils/glossary";

/**
 * Inline hover tooltip that explains networking terms in plain language.
 */
export default function TermTooltip({ term, text, children, className = "" }) {
  const definition = text || GLOSSARY[term];
  if (!definition) return children || term;

  return (
    <span className={`group relative inline-flex items-center gap-1 ${className}`}>
      <span>{children || term}</span>
      <HelpCircle
        className="h-3.5 w-3.5 text-slate-400 group-hover:text-sky-500 transition-colors cursor-help shrink-0"
        aria-label={`Explain ${term}`}
      />
      <span
        role="tooltip"
        className="pointer-events-none invisible opacity-0 group-hover:visible group-hover:opacity-100 transition-opacity duration-150 absolute bottom-full left-1/2 -translate-x-1/2 mb-2 z-50 w-64 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-normal leading-relaxed text-slate-700 dark:text-slate-200 shadow-lg"
      >
        <strong className="block font-semibold text-slate-900 dark:text-white mb-0.5">
          {term}
        </strong>
        {definition}
      </span>
    </span>
  );
}
