import { useId, useRef, type KeyboardEvent } from "react";

export interface SegmentedOption<T extends string | number> {
  value: T;
  label: string;
  disabled?: boolean;
}

interface SegmentedControlProps<T extends string | number> {
  "aria-label": string;
  value: T;
  options: SegmentedOption<T>[];
  onValueChange: (value: T) => void;
  disabled?: boolean;
  className?: string;
}

export function SegmentedControl<T extends string | number>({
  "aria-label": ariaLabel,
  value,
  options,
  onValueChange,
  disabled = false,
  className = "",
}: SegmentedControlProps<T>) {
  const name = useId();
  const inputRefs = useRef<Array<HTMLInputElement | null>>([]);

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>, index: number) => {
    const direction = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1
      : event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1 : 0;
    if (direction) {
      event.preventDefault();
      for (let offset = 1; offset <= options.length; offset += 1) {
        const nextIndex = (index + direction * offset + options.length) % options.length;
        if (disabled || options[nextIndex].disabled) continue;
        onValueChange(options[nextIndex].value);
        inputRefs.current[nextIndex]?.focus();
        return;
      }
    }

    if (event.key === "Home" || event.key === "End") {
      event.preventDefault();
      const indexes = options.map((option, optionIndex) => option.disabled ? -1 : optionIndex).filter(index => index >= 0);
      const nextIndex = event.key === "Home" ? indexes[0] : indexes[indexes.length - 1];
      if (nextIndex !== undefined) {
        onValueChange(options[nextIndex].value);
        inputRefs.current[nextIndex]?.focus();
      }
    }
  };

  return (
    <fieldset className={`segment-control ${className}`.trim()} role="radiogroup" aria-label={ariaLabel} disabled={disabled}>
      <legend className="sr-only">{ariaLabel}</legend>
      {options.map((option, index) => (
        <label className={`segment-control__choice${Object.is(value, option.value) ? " is-selected" : ""}`} key={String(option.value)}>
          <input
            ref={element => { inputRefs.current[index] = element; }}
            className="segment-control__radio"
            type="radio"
            name={name}
            value={String(option.value)}
            checked={Object.is(value, option.value)}
            disabled={disabled || option.disabled}
            onChange={() => onValueChange(option.value)}
            onKeyDown={event => handleKeyDown(event, index)}
          />
          <span>{option.label}</span>
        </label>
      ))}
    </fieldset>
  );
}
