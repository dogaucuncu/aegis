import { useState } from "react";
import type { FormEvent } from "react";
import { ApiError, setApiKey } from "../api";

function ApiKeyForm({ refused, onSaved }: { refused: boolean; onSaved: () => void }) {
  const [value, setValue] = useState("");
  const [hint, setHint] = useState("");

  const save = (e: FormEvent) => {
    e.preventDefault();
    const key = value.trim();
    if (!/^[!-~]+$/.test(key)) {
      setHint("Anahtarda yalnız İngilizce harf, rakam ve işaret olabilir; boşluk olamaz.");
      return;
    }
    setApiKey(key);
    setValue("");
    setHint("");
    onSaved();
  };

  return (
    <form onSubmit={save}>
      {refused ? "Sunucu bu API anahtarını kabul etmiyor." : "Sunucu bir API anahtarı istiyor."} Sunucudaki{" "}
      <code className="font-mono text-xs">AEGIS_API_KEYS</code> anahtarlarından birini girin; sekme kapanınca
      unutulur.
      <span className="mt-2 flex flex-wrap items-center gap-2">
        <input
          type="password"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoComplete="off"
          aria-label="API anahtarı"
          className="w-64 max-w-full rounded-md border border-white/15 bg-black/30 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-400/50 focus:outline-none"
        />
        <button className="cursor-pointer rounded-md border border-white/15 bg-white/[0.06] px-3 py-1.5 text-xs font-medium text-slate-100 transition-colors hover:bg-white/[0.12]">
          Gir
        </button>
        {hint && <span className="text-xs text-amber-200">{hint}</span>}
      </span>
    </form>
  );
}

// Why the server did not do something. `onKey`: an API key was entered, try again.
export function Problem({ error, onKey }: { error: Error; onKey: () => void }) {
  if (error instanceof ApiError && error.status === 401) {
    return <ApiKeyForm refused={error.keySent} onSaved={onKey} />;
  }
  if (error instanceof ApiError) {
    return (
      <>
        Sunucu isteği yerine getirmedi: <span className="font-mono text-xs">{error.message}</span>
      </>
    );
  }
  return <>Sunucudan yanıt gelmedi.</>;
}
