import React from 'react';
import { Zap, Cpu, Check } from 'lucide-react';

interface PipelineStepperProps {
  currentStageIndex: number;
  stages: { id: string, label: string }[];
}

const PipelineStepper: React.FC<PipelineStepperProps> = ({
  currentStageIndex,
  stages
}) => {
  const total = stages.length;
  const lastIndex = Math.max(1, total - 1);
  // Clamp the index into range; -1 means "not started yet".
  const idx = Math.min(currentStageIndex, lastIndex);
  const started = idx >= 0;
  const isDone = idx >= lastIndex;

  // Fill reaches the dot at `idx`: each dot sits at idx*10% of the track.
  const fillPct = started ? Math.min(100, (idx / lastIndex) * 90) : 0;
  const progressPct = started ? Math.round((idx / lastIndex) * 100) : 0;

  const activeLabel = started ? stages[Math.min(idx, total - 1)].label : 'STANDBY';
  const caption = isDone
    ? 'Pipeline complete'
    : started
      ? `Stage ${idx + 1} of ${total} · ${activeLabel}`
      : 'Awaiting first stage';

  return (
    <div className="pipeline-wrap">
      <div className="pipeline-caption" aria-live="polite">
        <span className="pipeline-caption-text">{caption}</span>
        <span className={`pipeline-progress-pct ${isDone ? 'done' : ''}`}>{progressPct}%</span>
      </div>
      <div
        className="pipeline-stepper"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progressPct}
        aria-label={`Scan pipeline: ${caption}`}
      >
        <div className="stepper-line-bg" />
        <div className="stepper-line-fill" style={{ width: `${fillPct}%` }} />
        {stages.map((s, i) => {
          const isActive = idx === i;
          const isCompleted = idx > i;
          return (
            <div
              key={s.id}
              className={`step ${isActive ? 'active' : ''} ${isCompleted ? 'completed' : ''}`}
              title={s.label}
            >
              <div className="step-dot">
                {isCompleted ? <Check size={16} /> : (isActive ? <Cpu size={20} className="active-icon" /> : (isDone ? <Zap size={16} /> : i + 1))}
              </div>
              <div className="step-label">{s.label}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default PipelineStepper;
