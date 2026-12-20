// @vitest-environment jsdom
import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import LoginForm from '../src/popup/components/LoginForm';
import { useAuthStore } from '../src/store/auth';

describe('account sign-in', () => {
  it('offers one browser approval action without any credential fields', () => {
    const login = vi.fn();
    useAuthStore.setState({ login, code: null });
    const { container } = render(<LoginForm />);
    expect(container.querySelector('input')).toBeNull();
    expect(container.textContent).not.toMatch(/Supabase|password|CLI code/i);
    fireEvent.click(screen.getByRole('button', { name: 'Sign in with ThreatCrush' }));
    expect(login).toHaveBeenCalledOnce();
  });

  it('shows the code for comparison without making the user type it', () => {
    const cancelCode = vi.fn();
    const code = { userCode: 'ABCD-EFGH', verificationUrl: 'https://threatcrush.com/oauth/device?user_code=ABCD-EFGH' };
    useAuthStore.setState({ code, cancelCode });
    const { container } = render(<LoginForm />);
    expect(container.querySelector('input')).toBeNull();
    expect(screen.getByLabelText('Sign-in code')).toHaveTextContent(code.userCode);
    expect(screen.getByRole('link', { name: /Reopen/ })).toHaveAttribute('href', code.verificationUrl);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(cancelCode).toHaveBeenCalledOnce();
  });
});
