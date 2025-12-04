"""Append-only transcript + TranscriptHash helpers."""

import json
import os
from datetime import datetime
from typing import List, Dict, Any
from app.common.utils import sha256_hex


class Transcript:
    """Manages append-only transcript file."""
    
    def __init__(self, transcript_path: str):
        self.transcript_path = transcript_path
        self.entries: List[Dict[str, Any]] = []
        self._load_existing()
    
    def _load_existing(self):
        """Load existing transcript entries if file exists."""
        if os.path.exists(self.transcript_path):
            with open(self.transcript_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            entry = json.loads(line)
                            self.entries.append(entry)
                        except json.JSONDecodeError:
                            continue
    
    def append(self, entry: Dict[str, Any]):
        """Append a new entry to the transcript."""
        self.entries.append(entry)
        # Append to file
        os.makedirs(os.path.dirname(self.transcript_path) if os.path.dirname(self.transcript_path) else '.', exist_ok=True)
        with open(self.transcript_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry) + '\n')
    
    def append_message(self, seqno: int, ts: int, ct: str, sig: str, direction: str):
        """Append a message entry."""
        entry = {
            "type": "message",
            "direction": direction,  # "sent" or "received"
            "seqno": seqno,
            "ts": ts,
            "ct": ct,
            "sig": sig,
            "timestamp": datetime.utcnow().isoformat()
        }
        self.append(entry)
    
    def compute_transcript_hash(self) -> str:
        """
        Compute Transcript_Hash = SHA256(concatenation of all log lines).
        """
        # Concatenate all entries as JSON lines
        lines = []
        for entry in self.entries:
            lines.append(json.dumps(entry, sort_keys=True))
        
        # Concatenate all lines
        concatenated = '\n'.join(lines)
        
        # Compute hash
        return sha256_hex(concatenated.encode('utf-8'))
    
    def export_transcript(self, output_path: str):
        """Export transcript to a file."""
        with open(output_path, 'w', encoding='utf-8') as f:
            for entry in self.entries:
                f.write(json.dumps(entry) + '\n')
    
    def get_all_entries(self) -> List[Dict[str, Any]]:
        """Get all transcript entries."""
        return self.entries.copy()
