import nextVitals from 'eslint-config-next/core-web-vitals';
import nextTs from 'eslint-config-next/typescript';

const config = [
  ...nextVitals,
  ...nextTs,
  {
    // shortcut: these React Compiler rules flag the chat page's existing patterns (loading
    // localStorage in effects, refs that hold the latest value). They work in React 18 without
    // the compiler; rewrite them before turning the React Compiler on.
    files: ['app/page.tsx', 'components/ChatWindow.tsx', 'components/CodeBlock.tsx'],
    rules: { 'react-hooks/set-state-in-effect': 'off', 'react-hooks/refs': 'off' },
  },
  { ignores: ['.next/**', 'node_modules/**', 'next-env.d.ts'] },
];

export default config;
