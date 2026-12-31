import { useEffect, useState } from "react";
import { RefreshCw, SlidersHorizontal, X } from "lucide-react";
import { fetchModelConfig, retrainModel, updateModelConfig } from "./api";
import type { ModelConfig } from "./types";

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function ModelSettingsModal({ open, onClose }: Props) {
  const [config, setConfig] = useState<ModelConfig | null>(null);
  const [contamination, setContamination] = useState(0.02);
  const [nEstimators, setNEstimators] = useState(150);
  const [source, setSource] = useState<"default_baseline" | "ingested_logs">("default_baseline");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setNotice(null);
    setError(null);
    fetchModelConfig()
      .then((cfg) => {
        setConfig(cfg);
        setContamination(cfg.contamination);
        setNEstimators(cfg.n_estimators);
      })
      .catch((err) =>
        setError(err instanceof Error ? err.message : "Failed to load model settings")
      );
  }, [open]);

  if (!open) return null;

  const handleSave = async () => {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const updated = await updateModelConfig({
        contamination,
        n_estimators: nEstimators,
      });
      setConfig(updated);
      setNotice("Updated Isolation Forest hyperparameters and retrained baseline.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update model");
    } finally {
      setBusy(false);
    }
  };

  const handleRetrain = async () => {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const result = await retrainModel({
        source,
        n_samples: 500,
        contamination,
      });
      setConfig(result);
      setNotice(result.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Retraining failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="model-settings-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-emerald-400" />
            <h2 id="model-settings-title" className="text-sm font-semibold text-slate-100">
              Isolation Forest Model Settings
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close model settings"
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-5 py-4 text-xs">
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-200">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-200">
              {notice}
            </div>
          )}

          {config && (
            <dl className="grid grid-cols-3 gap-2 rounded-lg bg-slate-950/70 p-3">
              <div>
                <dt className="text-slate-400">Training Source</dt>
                <dd className="mt-0.5 font-mono text-slate-100">
                  {config.training_source.replace("_", " ")}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Samples</dt>
                <dd className="mt-0.5 font-mono text-slate-100">{config.training_samples}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Last Trained</dt>
                <dd className="mt-0.5 font-mono text-slate-100">
                  {config.trained_at
                    ? new Date(config.trained_at).toLocaleTimeString()
                    : "—"}
                </dd>
              </div>
            </dl>
          )}

          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="contamination-slider" className="font-medium text-slate-300">
                Contamination Threshold
              </label>
              <span className="font-mono text-emerald-300">{(contamination * 100).toFixed(1)}%</span>
            </div>
            <input
              id="contamination-slider"
              type="range"
              min={0.005}
              max={0.25}
              step={0.005}
              value={contamination}
              onChange={(e) => setContamination(Number(e.target.value))}
              className="mt-2 w-full accent-emerald-500"
            />
            <p className="mt-1 text-[11px] text-slate-400">
              Higher contamination flags more statistical outliers; lower values tighten precision.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="estimators-input" className="block font-medium text-slate-300">
                Trees (n_estimators)
              </label>
              <input
                id="estimators-input"
                type="number"
                min={50}
                max={500}
                step={25}
                value={nEstimators}
                onChange={(e) => setNEstimators(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>

            <div>
              <label htmlFor="retrain-source" className="block font-medium text-slate-300">
                Retrain Baseline Source
              </label>
              <select
                id="retrain-source"
                value={source}
                onChange={(e) =>
                  setSource(e.target.value as "default_baseline" | "ingested_logs")
                }
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              >
                <option value="default_baseline">Synthetic Benign Baseline</option>
                <option value="ingested_logs">Ingested Benign Logs</option>
              </select>
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={handleSave}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              Apply Hyperparameters
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={handleRetrain}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              Retrain Now
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
