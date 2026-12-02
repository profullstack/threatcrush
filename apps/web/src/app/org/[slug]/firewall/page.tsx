import { AuthProvider } from "@/lib/auth-context";
import FirewallContent from "./firewall-content";

export const metadata = { title: "Agent firewall · ThreatCrush" };

export default async function FirewallPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  return (
    <AuthProvider>
      <FirewallContent slug={slug} />
    </AuthProvider>
  );
}
