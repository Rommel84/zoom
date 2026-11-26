import { useEffect, useState } from 'react';
import { originalRegister } from '@/src/lib/original-register';

declare global {
  interface Window {
    LTRegister?: typeof originalRegister;
  }
}

export function TrainingLog() {
  const [ready, setReady] = useState(false);

  useEffect(() => {
    window.LTRegister = originalRegister;
    setReady(true);
    return () => {
      delete window.LTRegister;
    };
  }, []);

  return (
    <div className="h-dvh w-full bg-[#0a0d0b]">
      {ready ? (
        <iframe
          title="Registro Zoom Liberi Tutti"
          src="/original-register.html"
          className="block h-full w-full border-0"
        />
      ) : null}
    </div>
  );
}
