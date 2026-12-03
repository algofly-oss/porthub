import { useState } from "react";
import { IconEye, IconEyeOff } from "@tabler/icons-react";

export default function SharePasswordField({ value, compact = false, ...props }) {
  const [visible, setVisible] = useState(false);
  const Eye = visible ? IconEyeOff : IconEye;
  return (
    <div className="relative">
      <input {...props} value={value} type={visible ? "text" : "password"}
        spellCheck={false} autoCapitalize="none" autoCorrect="off"
        className={`${compact ? "h-9 bg-transparent pl-2 pr-10" : "h-11 bg-control pl-3 pr-12"} w-full rounded-lg border-0 text-sm outline-none ring-0 focus:border-0 focus:outline-none focus:ring-0 focus-visible:outline-none focus-visible:ring-0`} />
      <button type="button" aria-label={visible ? "Hide password" : "Show password"}
        aria-pressed={visible} onClick={() => setVisible(current => !current)}
        className={`absolute right-0 top-0 flex ${compact ? "h-9 w-9" : "h-11 w-11"} items-center justify-center rounded-lg text-muted-foreground outline-none hover:bg-accent hover:text-foreground`}>
        <Eye size={18} aria-hidden="true" />
      </button>
    </div>
  );
}
