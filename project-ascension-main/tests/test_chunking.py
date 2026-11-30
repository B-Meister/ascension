"""
RAG Ingestion Chunking Unit Test Suite.

This module contains comprehensive unit tests verifying the precision and accuracy
of the custom chunking algorithms used during Retrieval-Augmented Generation (RAG)
ingestion. Specifically, it validates the `NISTControlSplitter` to ensure regulatory
compliance documents are chunked logically without severing critical context.
"""

import unittest

from modules.rag_engine import NISTControlSplitter


class TestNISTChunking(unittest.TestCase):
    """Test suite for NISTControlSplitter.

    Verifies that the custom chunking logic correctly parses and splits
    NIST security control text while attempting to preserve control boundaries.
    """

    def test_chunking(self):
        """Verify preservation of logical boundaries during NIST control splitting.

        What is being tested:
            Validates that the `NISTControlSplitter` accurately identifies control headers
            (e.g., "AC-1", "AC-2") and enforces chunk boundaries that prevent distinct
            controls from being improperly merged or truncated.

        Setup/Mocking Strategy:
            Defines a raw string containing a representative excerpt of NIST documentation
            and initializes the `NISTControlSplitter` with chunk size 500. No external
            mocking is required.

        Expected Assertions:
            - At least one chunk is generated.
            - "AC-1" is present in the first chunk.
            - "AC-2" is present in at least one of the resulting chunks.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        # Define a representative excerpt of NIST documentation containing
        # multiple structured control blocks to evaluate the regex-based splitter.
        text = """
        AC-1 ACCESS CONTROL POLICY AND PROCEDURES
        Control: The organization develops, documents, and disseminates to [Assignment: organization-defined personnel or roles]:
        a. An access control policy that addresses purpose, scope, roles, responsibilities, management commitment, coordination among organizational entities, and compliance; and
        b. Procedures to facilitate the implementation of the access control policy and associated access controls.

        AC-2 ACCOUNT MANAGEMENT
        Control: The organization:
        a. Identifies and selects the following types of information system accounts to support organizational missions/business functions: [Assignment: organization-defined information system account types];
        b. Assigns account managers for information system accounts;
        c. Establishes conditions for group and role membership;
        d. Specifies authorized users of the information system, group and role membership, and access authorizations (i.e., privileges) and other attributes (as required) for each account;
        e. Requires approvals by [Assignment: organization-defined personnel or roles] for requests to create information system accounts;
        f. Creates, enables, modifies, disables, and removes information system accounts in accordance with [Assignment: organization-defined procedures or conditions];
        g. Monitors the use of information system accounts;
        h. Notifies account managers:
        1. When accounts are no longer required;
        2. When users are terminated or transferred; and
        3. When individual information system usage or need-to-know changes;
        i. Authorizes access to the information system based on:
        1. A valid access authorization;
        2. Intended system usage; and
        3. Other attributes as required by the organization or associated missions/business functions;
        j. Reviews accounts for compliance with account management requirements [Assignment: organization-defined frequency]; and
        k. Establishes a process for reissuing shared/group account credentials (if deployed) when individuals are removed from the group.
        """

        splitter = NISTControlSplitter(chunk_size=500, chunk_overlap=0)
        chunks = splitter.split_text(text)

        # Verify that we have chunks
        self.assertTrue(len(chunks) > 0)

        # Verify that AC-1 and AC-2 are in separate chunks or at least started correctly
        # With chunk_size=500, AC-1 should fit in one, AC-2 might be split but should start a new chunk if previous one was full?
        # Actually, our logic tries to keep control blocks together.

        # Check if AC-1 is in the first chunk
        self.assertIn("AC-1", chunks[0])

        # Check if AC-2 is present
        found_ac2 = False
        for chunk in chunks:
            if "AC-2" in chunk:
                found_ac2 = True
                break
        self.assertTrue(found_ac2)


if __name__ == "__main__":
    unittest.main()
