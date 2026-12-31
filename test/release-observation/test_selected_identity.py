"""Exact syscall outcomes for the selected diagnostic identity reader."""
import errno
import os
import unittest
from unittest.mock import patch

import selected_adapter as selected


class IdentityReadReceipts(unittest.TestCase):
    # This is a parser/syscall double, never reconstructed historical metadata.
    raw=b'7 (owned task) R '+b'0 '*18+b'123456\n'

    def test_success_keeps_post_read_close_and_starttime(self):
        receipt={}
        with patch.object(selected.os,'open',return_value=42) as opened, \
                patch.object(selected.os,'pread',return_value=self.raw) as read, \
                patch.object(selected.os,'close') as closed:
            self.assertEqual(selected.task_start(7,8,receipt),123456)
        opened.assert_called_once_with('/proc/7/task/8/stat',os.O_RDONLY)
        read.assert_called_once_with(42,4096,0);closed.assert_called_once_with(42)
        self.assertEqual(receipt['starttime'],123456)
        self.assertEqual(receipt['read_bytes'],len(self.raw))
        self.assertEqual(receipt['close_result'],0)
        self.assertNotIn('error',receipt)
        self.assertTrue(receipt['at_ns']<=receipt['opened_ns']<=receipt['read_finished_ns']<=
                        receipt['closed_ns']<=receipt['finished_ns'])

    def test_disappeared_path_keeps_open_errno_without_claiming_a_read(self):
        receipt={}
        with patch.object(selected.os,'open',side_effect=FileNotFoundError(errno.ENOENT,'task gone')), \
                patch.object(selected.os,'pread') as read, patch.object(selected.os,'close') as closed:
            with self.assertRaises(FileNotFoundError):selected.task_start(7,8,receipt)
        read.assert_not_called();closed.assert_not_called()
        self.assertEqual(receipt['error'],dict(stage='open',type='FileNotFoundError',errno=errno.ENOENT))
        self.assertNotIn('fd',receipt);self.assertNotIn('starttime',receipt)

    def test_stale_held_open_preserves_pread_errno_and_closes(self):
        receipt={}
        with patch.object(selected.os,'open',return_value=42), \
                patch.object(selected.os,'pread',side_effect=ProcessLookupError(errno.ESRCH,'task gone')), \
                patch.object(selected.os,'close') as closed:
            with self.assertRaises(ProcessLookupError):selected.task_start(7,8,receipt)
        closed.assert_called_once_with(42)
        self.assertEqual(receipt['error'],dict(stage='pread',type='ProcessLookupError',errno=errno.ESRCH))
        self.assertEqual(receipt['close_result'],0);self.assertNotIn('starttime',receipt)

    def test_incomplete_or_malformed_read_remains_failure(self):
        for raw,exception in [(b'',RuntimeError),(b'x'*4096,RuntimeError),
                (self.raw.replace(b'123456',b'invalid'),ValueError)]:
            with self.subTest(raw_bytes=len(raw)):
                receipt={}
                with patch.object(selected.os,'open',return_value=42), \
                        patch.object(selected.os,'pread',return_value=raw), \
                        patch.object(selected.os,'close') as closed:
                    with self.assertRaises(exception):selected.task_start(7,8,receipt)
                closed.assert_called_once_with(42)
                self.assertEqual(receipt['error']['stage'],'parse')
                self.assertNotIn('starttime',receipt)

    def test_failed_close_cannot_be_a_successful_receipt(self):
        receipt={}
        with patch.object(selected.os,'open',return_value=42), \
                patch.object(selected.os,'pread',return_value=self.raw), \
                patch.object(selected.os,'close',side_effect=OSError(errno.EBADF,'closed')):
            with self.assertRaises(OSError):selected.task_start(7,8,receipt)
        self.assertEqual(receipt['close_error']['errno'],errno.EBADF)
        self.assertNotIn('close_result',receipt)


if __name__=='__main__':unittest.main()
