import { defineConfig } from 'vitest/config';
import path from 'path';

export default defineConfig({
  resolve: {
    alias: {
      '@aosint/core': path.resolve(__dirname, 'packages/core/src/index.ts'),
      '@aosint/adapters': path.resolve(__dirname, 'packages/osint-adapters/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'apps/**/*.test.ts', 'workers/**/*.test.ts'],
  },
});
