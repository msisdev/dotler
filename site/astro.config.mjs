import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightThemeBlack from 'starlight-theme-black';

export default defineConfig({
  site: 'https://msisdev.github.io',
  base: '/dotler',
  integrations: [
    starlight({
      title: 'dotler',
      description: 'A dotfile manager with selective encryption, Git sharing, and built-in AI/MCP tooling.',
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/msisdev/dotler',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/msisdev/dotler/edit/main/site/',
      },
      customCss: ['./src/styles/custom.css'],
      plugins: [
        starlightThemeBlack({
          navLinks: [
            { label: 'Docs', slug: 'getting-started/overview' },
            { label: 'Guides', slug: 'guides/configuration' },
            { label: 'Vault', slug: 'vault/encryption' },
            { label: 'AI & MCP', slug: 'ai/overview' },
            { label: 'CLI', slug: 'reference/cli' },
          ],
        }),
      ],
      sidebar: [
        {
          label: 'Getting Started',
          items: [
            { slug: 'getting-started/overview' },
            { slug: 'getting-started/installation' },
            { slug: 'getting-started/quick-start' },
            { slug: 'getting-started/migrating-from-symlink' },
          ],
        },
        {
          label: 'Guides',
          items: [
            { slug: 'guides/configuration' },
            { slug: 'guides/selection-and-templates' },
            { slug: 'guides/sync-and-tidy' },
            { slug: 'guides/git-sharing' },
          ],
        },
        {
          label: 'Vault & Encryption',
          items: [
            { slug: 'vault/encryption' },
            { slug: 'vault/keyring-and-sharing' },
            { slug: 'vault/rotation-and-recovery' },
          ],
        },
        {
          label: 'AI & Automation',
          items: [
            { slug: 'ai/overview' },
            { slug: 'ai/mcp-server' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { slug: 'reference/cli' },
            { slug: 'reference/env-and-exit-codes' },
          ],
        },
      ],
    }),
  ],
});
