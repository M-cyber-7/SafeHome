import { invoke } from '@tauri-apps/api/core';
import { describe, expect, it, vi } from 'vitest';
import { nativeTransport } from './transport';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));

describe('local setup IPC', () => {
  it('imports the fixed local credential without accepting an origin or a token from the renderer', async () => {
    vi.mocked(invoke).mockResolvedValueOnce('saved');
    await expect(nativeTransport.connectLocal?.()).resolves.toBe('saved');
    expect(invoke).toHaveBeenLastCalledWith('connect_local');

    await nativeTransport.connect('https://daemon.example/', 'manual-token');
    expect(invoke).toHaveBeenLastCalledWith('connect', {
      daemonUrl: 'https://daemon.example/', token: 'manual-token'
    });
  });

  it('forwards the explicit authorization choice without replacing it', async () => {
    for (const authorized of [false, true]) {
      await nativeTransport.configureLocal?.('eth0', '192.168.1.0/24', authorized);
      expect(invoke).toHaveBeenLastCalledWith('configure_local', {
        interface: 'eth0', subnet: '192.168.1.0/24', authorized
      });
    }
  });
});
