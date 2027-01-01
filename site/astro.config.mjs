import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightThemeNord from 'starlight-theme-nord';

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
      components: {
        PageTitle: './src/components/PageTitle.astro',
      },
      plugins: [starlightThemeNord()],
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
          label: 'How AI Works with dotler',
          items: [
            { slug: 'ai/how-ai-works' },
            { slug: 'ai/keeping-secrets-safe' },
          ],
        },
        {
          label: 'What dotler Can Do',
          items: [
            { slug: 'capabilities/managing-dotfiles' },
            { slug: 'capabilities/encrypting-files' },
            { slug: 'capabilities/sharing-with-git' },
          ],
        },
        {
          label: 'Specification',
          items: [
            { slug: 'spec/dotler-toml' },
            { slug: 'spec/config-and-state' },
            { slug: 'spec/vault' },
            { slug: 'spec/cli' },
            { slug: 'spec/mcp-and-json' },
          ],
        },
      ],
    }),
  ],
});
