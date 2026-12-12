import { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { api } from './api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(localStorage.getItem('token'));
  const [user, setUser] = useState(JSON.parse(localStorage.getItem('user') || 'null'));

  function save(data) {
    localStorage.setItem('token', data.token);
    localStorage.setItem('user', JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
  }

  const updateUser = useCallback((patch) => {
    setUser((prev) => {
      if (!prev) return prev;
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem('user', JSON.stringify(next));
      } catch {
        /* ignore storage errors */
      }
      return next;
    });
  }, []);

  useEffect(() => {
    if (!token) return;
    let alive = true;
    api('/me', { token })
      .then((d) => {
        if (alive && d && d.username) {
          updateUser({
            id: d.id,
            username: d.username,
            email: d.email,
            role: d.role,
            avatar_url: d.avatar_url || null,
          });
        }
      })
      .catch(() => {});
    return () => { alive = false; };
  }, [token, updateUser]);

  async function login(username, password) {
    const data = await api('/login', { method: 'POST', body: { username, password } });
    save(data);
  }

  async function googleLogin(credential) {
    const data = await api('/google', { method: 'POST', body: { credential } });
    save(data);
  }

  function logout() {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    setToken(null);
    setUser(null);
    try {
      window.google?.accounts?.id?.disableAutoSelect?.();
    } catch {
      /* ignore */
    }
  }

  return (
    <AuthContext.Provider value={{ token, user, login, googleLogin, logout, saveSession: save, updateUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
