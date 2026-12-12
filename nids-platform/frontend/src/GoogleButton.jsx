import { useEffect, useRef } from 'react';
import { api } from './api';
import { useAuth } from './AuthContext';
import { useTheme } from './theme';

function loadScript() {
  return new Promise((resolve, reject) => {
    if (window.google?.accounts?.id) return resolve();
    const existing = document.getElementById('gsi-script');
    if (existing) {
      existing.addEventListener('load', resolve);
      return;
    }
    const s = document.createElement('script');
    s.id = 'gsi-script';
    s.src = 'https://accounts.google.com/gsi/client';
    s.async = true;
    s.onload = resolve;
    s.onerror = reject;
    document.head.appendChild(s);
  });
}

export default function GoogleButton({ onSuccess, onError }) {
  const { googleLogin, user } = useAuth();
  const [, , resolvedTheme] = useTheme();
  const ref = useRef(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const { client_id } = await api('/google-config');
        if (!client_id) return;
        await loadScript();
        if (cancelled || !ref.current) return;

        // Clear any remembered Google session state on this origin so GIS renders
        // the neutral "Sign in with Google" button and opens the full account chooser
        // instead of the personalized "Continue as <Name>" One Tap button.
        try {
          if (!user && window.google?.accounts?.id?.disableAutoSelect) {
            window.google.accounts.id.disableAutoSelect();
          }
          if (window.google?.accounts?.id?.cancel) {
            window.google.accounts.id.cancel();
          }
        } catch {
          /* ignore */
        }

        window.google.accounts.id.initialize({
          client_id,
          auto_select: false,
          itp_support: false,
          use_fedcm_for_prompt: false,
          use_fedcm_for_button: false,
          ux_mode: 'popup',
          context: 'signin',
          callback: async (resp) => {
            try {
              await googleLogin(resp.credential);
              onSuccess && onSuccess();
            } catch (err) {
              onError && onError(err.message);
            }
          },
        });
        ref.current.innerHTML = '';
        const containerWidth = Math.min(340, Math.max(240, Math.floor(ref.current.parentElement?.clientWidth || 300)));
        window.google.accounts.id.renderButton(ref.current, {
          type: 'standard',
          theme: resolvedTheme === 'light' ? 'outline' : 'filled_black',
          size: 'large',
          text: 'signin_with',
          shape: 'pill',
          logo_alignment: 'left',
          width: containerWidth,
        });
      } catch {
        onError && onError('Could not load Google sign-in');
      }
    })();
    return () => { cancelled = true; };
  }, [resolvedTheme]);

  return <div ref={ref} className="au-google-wrap" />;
}