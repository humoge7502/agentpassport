import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  reactStrictMode: true,
  async rewrites() {
    const apiBase = process.env.AGENTPASSPORT_API_URL || 'http://127.0.0.1:4000';
    return [
      {
        source: '/api/backend/:path*',
        destination: `${apiBase}/v1/:path*`,
      },
    ];
  },
};

export default nextConfig;
