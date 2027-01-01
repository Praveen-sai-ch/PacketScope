import { EmptyState } from "../components/Common/StateViews";

export default function PhasePlaceholder({ icon, title, phase, description }) {
  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          {title}
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Scheduled for Phase {phase}
        </p>
      </div>
      <EmptyState
        icon={icon}
        title={`${title} comes in Phase ${phase}`}
        description={description}
      />
    </div>
  );
}
