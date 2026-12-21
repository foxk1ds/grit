'use client';

// Where the mentor's answer will appear (Stage 4). For now it explains what the student sees.
import { GraduationCap } from 'lucide-react';
import type { Incident } from '@/lib/mentor/db';
import { categoryOf, severityOf } from './labels';

export default function MentorPanel({ incident }: { incident: Incident | null }) {
  const category = incident ? categoryOf(incident.category) : null;
  return (
    <section aria-labelledby="mentor-title" className="flex min-h-0 flex-col border-t border-border bg-panel lg:w-[360px] lg:shrink-0 lg:border-l lg:border-t-0">
      <div className="flex h-12 shrink-0 items-center gap-2 border-b border-border px-4">
        <GraduationCap className="h-4 w-4 text-muted-foreground" aria-hidden />
        <h2 id="mentor-title" className="text-xs font-semibold text-foreground">Mentor</h2>
        <span className="pill ml-auto">coming in Stage 4</span>
      </div>
      <div className="thin-scrollbar min-h-0 flex-1 space-y-4 overflow-y-auto p-4 text-sm leading-relaxed">
        {incident ? (
          <>
            <div className="rounded-lg border border-border bg-elevated p-3">
              <p className="text-xs text-muted-foreground">Selected incident</p>
              <p className="mt-1 font-medium text-foreground">
                {category!.label} · {severityOf(incident.severity).label}
              </p>
              <p className="mt-1 text-muted-foreground">{category!.hint}</p>
            </div>
            <div className="rounded-lg border border-dashed border-border p-3 text-muted-foreground">
              <p className="font-medium text-foreground">The mentor will ask you:</p>
              <ol className="mt-2 list-decimal space-y-1 pl-5">
                <li>What type of attack is this?</li>
                <li>Which log lines prove it?</li>
                <li>What is a safe first action?</li>
              </ol>
              <p className="mt-3 text-xs">Then it explains your answer. The local model is added in Stage 4.</p>
            </div>
          </>
        ) : (
          <p className="text-muted-foreground">Pick an incident in the list. The mentor will help you work out what happened.</p>
        )}
      </div>
    </section>
  );
}
