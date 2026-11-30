"use client";

import { useState, useEffect } from "react";
import { QRCodeSVG } from "qrcode.react";

interface ScanData {
  count: number;
  epcs: string[];
}

export default function LibrarianDemoPage() {
  const [scanData, setScanData] = useState<ScanData>({ count: 0, epcs: [] });
  const [loading, setLoading] = useState(true);

  // Poll the FastAPI backend every 1 second for real-time updates
  useEffect(() => {
    const fetchActiveScan = async () => {
      try {
        const res = await fetch("http://localhost:8000/api/active-scan");
        const data = await res.json();
        setScanData(data);
      } catch (error) {
        console.error("Failed to fetch scan data", error);
      } finally {
        setLoading(false);
      }
    };

    // Initial fetch
    fetchActiveScan();

    // Set up polling interval
    const interval = setInterval(fetchActiveScan, 1000);
    return () => clearInterval(interval);
  }, []);

  // Convert the current state to a string to encode inside the dynamic QR code
  const qrPayload = JSON.stringify(scanData.epcs);

  return (
    <main className="min-h-screen bg-gray-50 flex flex-col items-center justify-center p-8">
      <div className="bg-white shadow-xl rounded-2xl p-8 max-w-md w-full text-center border border-gray-100">
        
        <h1 className="text-2xl font-bold text-gray-800 mb-2">
          RFID Library Checkout Demo
        </h1>
        <p className="text-sm text-gray-500 mb-6">
          Place books on the reader to update scan state
        </p>

        {/* Live Book Counter Badge */}
        <div className="bg-blue-50 border border-blue-100 rounded-xl p-4 mb-6">
          <span className="text-sm font-medium text-blue-600 block">
            Books Currently on Scan
          </span>
          <span className="text-4xl font-extrabold text-blue-700">
            {scanData.count}
          </span>
        </div>

        {/* Dynamic QR Code Section */}
        <div className="flex flex-col items-center justify-center bg-gray-50 p-6 rounded-xl border border-gray-200 mb-6">
          <div className="bg-white p-3 rounded-lg shadow-sm">
            {/* The QR code dynamically re-renders whenever qrPayload changes */}
            <QRCodeSVG value={qrPayload} size={200} level="M" />
          </div>
          <span className="text-xs text-gray-400 mt-3 font-mono">
            {scanData.count === 0 ? "Waiting for books..." : "QR Synced with Active Stack"}
          </span>
        </div>

        {/* Live EPC List for verification */}
        <div className="text-left bg-gray-900 text-gray-200 p-4 rounded-xl font-mono text-xs overflow-x-auto max-h-32">
          <p className="text-gray-400 mb-1 border-b border-gray-800 pb-1">Detected Tags:</p>
          {scanData.epcs.length === 0 ? (
            <p className="text-gray-500 italic py-1">No items detected</p>
          ) : (
            scanData.epcs.map((epc, idx) => (
              <div key={idx} className="py-0.5 text-green-400">
                › {epc}
              </div>
            ))
          )}
        </div>

      </div>
    </main>
  );
}