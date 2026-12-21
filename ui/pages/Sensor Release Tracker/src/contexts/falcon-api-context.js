import FalconApi from '@crowdstrike/foundry-js';
import { createContext, useCallback, useEffect, useMemo, useState } from 'react';

const FalconApiContext = createContext(null);

// The Falcon console always renders the page in an iframe. Opened directly in
// a browser there is no host to connect to, so the page previews sample data.
const isEmbedded = window.parent !== window;

function useFalconApiContext() {
  const falcon = useMemo(() => new FalconApi(), []);
  // 'connecting' | 'connected' | 'failed' | 'preview'
  const [status, setStatus] = useState(isEmbedded ? 'connecting' : 'preview');

  const connect = useCallback(async () => {
    setStatus('connecting');
    try {
      await falcon.connect(); // rejects by itself if the console doesn't answer
      setStatus(falcon.isConnected ? 'connected' : 'failed');
    } catch (err) {
      console.error('Falcon connection error:', err);
      setStatus('failed');
    }
  }, [falcon]);

  useEffect(() => {
    if (isEmbedded) connect();
  }, [connect]);

  return { falcon, status, connect };
}

export { useFalconApiContext, FalconApiContext };
