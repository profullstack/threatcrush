import type { Metadata } from "next";
import DeviceApproval from "./device-approval";

export const metadata: Metadata = {
  title: "Connect your browser extension — ThreatCrush",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default function DevicePage() {
  return <DeviceApproval />;
}
