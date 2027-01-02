import clsx from "clsx";
import { Check, Copy, Loader2, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type KeyboardEvent, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { Link } from "react-router";
import { toast } from "@/stores/ui";

type Tone = "primary" | "secondary" | "danger" | "ghost";
const TONES: Record<Tone, string> = {
  primary: "bg-accent text-canvas font-semibold hover:bg-[#7dd3fc]",
  secondary: "border border-line-strong text-ink hover:bg-elevated",
  danger: "border border-critical text-[#fda4af] hover:bg-critical/15",
  ghost: "text-muted hover:bg-elevated hover:text-ink",
};
const BASE = "inline-flex min-h-9 items-center justify-center gap-2 rounded-control px-3 py-1.5 text-sm whitespace-nowrap disabled:cursor-not-allowed disabled:opacity-50";

export function Button({ tone = "secondary", busy, className, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { tone?: Tone; busy?: boolean }) {
  return (
    <button type="button" {...rest} disabled={rest.disabled || busy} aria-busy={busy || undefined} className={clsx(BASE, TONES[tone], className)}>
      {busy && <Loader2 aria-hidden className="size-4 animate-spin" />}
      {children}
    </button>
  );
}
export function LinkButton({ to, tone = "secondary", className, children }: { to: string; tone?: Tone; className?: string; children: ReactNode }) {
  return <Link to={to} className={clsx(BASE, TONES[tone], className)}>{children}</Link>;
}
export function IconButton({ label, children, className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <button type="button" aria-label={label} title={label} {...rest} className={clsx("inline-flex size-9 items-center justify-center rounded-control text-muted hover:bg-elevated hover:text-ink", className)}>{children}</button>;
}

interface FieldProps { label: string; hint?: ReactNode; error?: string; hideLabel?: boolean }
function useField({ hint, error }: FieldProps) {
  const id = useId();
  const described = [hint && `${id}-hint`, error && `${id}-error`].filter(Boolean).join(" ") || undefined;
  return { id, props: { id, "aria-describedby": described, "aria-invalid": error ? true : undefined } };
}
function Wrap({ id, label, hint, error, hideLabel, children, className }: FieldProps & { id: string; children: ReactNode; className?: string }) {
  return (
    <div className={clsx("min-w-0", className)}>
      <label htmlFor={id} className={hideLabel ? "sr-only" : "mb-1 block text-xs font-medium text-muted"}>{label}</label>
      {children}
      {hint && <p id={`${id}-hint`} className="mt-1 text-xs text-muted">{hint}</p>}
      {error && <p id={`${id}-error`} role="alert" className="mt-1 text-xs text-[#fda4af]">{error}</p>}
    </div>
  );
}
export function Input({ label, hint, error, hideLabel, className, ...rest }: InputHTMLAttributes<HTMLInputElement> & FieldProps) {
  const f = useField({ label, hint, error });
  return <Wrap id={f.id} {...{ label, hint, error, hideLabel, className }}><input {...rest} {...f.props} className="field" /></Wrap>;
}
export function Textarea({ label, hint, error, hideLabel, className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & FieldProps) {
  const f = useField({ label, hint, error });
  return <Wrap id={f.id} {...{ label, hint, error, hideLabel, className }}><textarea rows={3} {...rest} {...f.props} className="field" /></Wrap>;
}
export function Select({ label, hint, error, hideLabel, className, options, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & FieldProps & { options: { value: string; label: string }[] }) {
  const f = useField({ label, hint, error });
  return (
    <Wrap id={f.id} {...{ label, hint, error, hideLabel, className }}>
      <select {...rest} {...f.props} className="field">{options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
    </Wrap>
  );
}
export function Checkbox({ label, hint, className, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, "type"> & { label: ReactNode; hint?: ReactNode }) {
  const id = useId();
  return (
    <div className={clsx("flex items-start gap-2.5", className)}>
      <input type="checkbox" {...rest} id={id} aria-describedby={hint ? `${id}-hint` : undefined} className="mt-0.5 size-4 shrink-0 accent-[#38bdf8]" />
      <span><label htmlFor={id} className="text-sm">{label}</label>{hint && <span id={`${id}-hint`} className="block text-xs text-muted">{hint}</span>}</span>
    </div>
  );
}

/** Built on <dialog>, so the browser keeps focus inside, closes on Escape and gives focus back. */
export function Dialog({ title, onClose, children, side = false, wide = false }: { title: ReactNode; onClose: () => void; children: ReactNode; side?: boolean; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const el = ref.current!;
    if (!el.open) el.showModal();
    return () => el.close();
  }, []);
  return (
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions -- a click on the backdrop closes it; Escape does the same from the keyboard
    <dialog
      ref={ref} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); if (e.target === ref.current) onClose(); }}
      onMouseDown={(e) => { if (e.target === ref.current) onClose(); }}
      className={clsx("bg-elevated p-0 text-ink", side ? "m-0 ml-auto h-dvh max-h-dvh w-full max-w-xl border-l border-line" : clsx("m-auto w-[calc(100%-2rem)] rounded-card border border-line", wide ? "max-w-3xl" : "max-w-lg"))}
    >
      <div className={clsx("flex flex-col", side ? "h-full" : "max-h-[85dvh]")}>
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <h2 id={id} className="min-w-0 text-base font-semibold break-words">{title}</h2>
          <IconButton label="Close" onClick={onClose} className="-mr-2 shrink-0"><X className="size-4" aria-hidden /></IconButton>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </div>
    </dialog>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange, label }: { tabs: { id: T; label: ReactNode }[]; value: T; onChange: (id: T) => void; label: string }) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const move = (e: KeyboardEvent) => {
    const at = tabs.findIndex((t) => t.id === value);
    const to = e.key === "ArrowRight" ? at + 1 : e.key === "ArrowLeft" ? at - 1 : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : null;
    if (to === null) return;
    e.preventDefault();
    const next = tabs[(to + tabs.length) % tabs.length];
    onChange(next.id);
    refs.current[next.id]?.focus();
  };
  return (
    <div role="tablist" aria-label={label} className="flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((t) => (
        <button
          key={t.id} ref={(el) => { refs.current[t.id] = el; }} type="button" role="tab" aria-selected={t.id === value} tabIndex={t.id === value ? 0 : -1} onKeyDown={move} onClick={() => onChange(t.id)}
          className={clsx("-mb-px border-b-2 px-3 py-2 text-sm whitespace-nowrap", t.id === value ? "border-accent text-ink" : "border-transparent text-muted hover:text-ink")}
        >{t.label}</button>
      ))}
    </div>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setDone(true);
      setTimeout(() => setDone(false), 1500);
    } catch {
      toast("error", "Copying is blocked in this browser. Select the text and copy it by hand.");
    }
  };
  return <Button tone="ghost" onClick={copy} className="shrink-0 px-2 text-xs" aria-label={`${label} to clipboard`}>{done ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}{done ? "Copied" : label}</Button>;
}
export function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted">{label}</p>
      <div className="flex items-center gap-1 rounded-control border border-line bg-canvas py-1 pr-1 pl-3"><code className="mono min-w-0 flex-1 break-all">{value}</code><CopyButton value={value} /></div>
    </div>
  );
}

/** A button that asks first. With `reason`, the person must write why, and it goes to the audit log. */
export function ConfirmButton({ title, children, label, confirm, onConfirm, reason, busy, tone = "danger", trigger = "secondary" }: { title: string; children?: ReactNode; label: ReactNode; confirm: string; onConfirm: (reason: string) => void; reason?: boolean; busy?: boolean; tone?: Tone; trigger?: Tone }) {
  const [open, setOpen] = useState(false);
  const [why, setWhy] = useState("");
  return (
    <>
      <Button tone={trigger} busy={busy} onClick={() => { setWhy(""); setOpen(true); }}>{label}</Button>
      {open && (
        <Dialog title={title} onClose={() => setOpen(false)}>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); setOpen(false); onConfirm(why); }}>
            {children && <div className="text-muted">{children}</div>}
            {reason && <Textarea label="Reason" required minLength={5} maxLength={500} value={why} onChange={(e) => setWhy(e.target.value)} hint="Saved in the audit log." />}
            <div className="flex justify-end gap-2"><Button onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" tone={tone}>{confirm}</Button></div>
          </form>
        </Dialog>
      )}
    </>
  );
}
