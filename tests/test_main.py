import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import main as m

class SecurityTests(unittest.TestCase):
    def test_allowed_url(self):
        hosts = {'example.com'}
        self.assertEqual(m.safe_url('https://example.com/article', hosts), 'https://example.com/article')
        for url in ('http://example.com/', 'https://example.com.evil.test/', 'https://example.com@evil.test/', 'https://example.com:444/', 'https://127.0.0.1/'):
            self.assertIsNone(m.safe_url(url, hosts))
    def test_dns_mixed(self):
        with patch.object(m.socket,'getaddrinfo',return_value=[(0,0,0,'',('8.8.8.8',443)),(0,0,0,'',('127.0.0.1',443))]):
            self.assertEqual(m.resolve_public_ips('example.com'), [])
    def test_dns_public(self):
        with patch.object(m.socket,'getaddrinfo',return_value=[(0,0,0,'',('8.8.8.8',443))]):
            self.assertEqual(m.resolve_public_ips('example.com'), ['8.8.8.8'])
    def test_ai_integrity(self):
        valid={'items':[{'article_id':'NEWS-0001','summary':'test'}]}
        self.assertTrue(m.valid_digest(valid,{'NEWS-0001'}))
        self.assertFalse(m.valid_digest(valid,{'NEWS-0001','NEWS-0002'}))
        self.assertFalse(m.valid_digest({'items':[dict(valid['items'][0],source='https://evil.test')]},{'NEWS-0001'}))
    def test_news_key(self):
        item={'link':'https://example.com/article','_cve_recs':[]}
        self.assertEqual(m.news_key(item),m.news_key(dict(item, title='new headline')))
        self.assertNotEqual(m.news_key(item),m.news_key(dict(item,_cve_recs=[{'cve':'CVE-2026-1234','kev':True,'kev_added':'2026-12-12'}])))
    def test_history(self):
        with tempfile.TemporaryDirectory() as d, patch.object(m,'STATE_PATH',Path(d)/'state.json'):
            today=datetime.datetime.now(m.KST).date().isoformat()
            history={'a'*64:today,'completed':today,'bad':today,'b'*64:'2000-01-01'}
            m.save_history(history)
            self.assertEqual(m.load_history(),{'a'*64:today,'completed':today})
    def test_daily_guard(self):
        today=datetime.datetime.now(m.KST).date().isoformat()
        with patch.dict(m.os.environ,{'SECNEWS_MODE':'production'}),patch.object(m,'load_history',return_value={'completed':today}),patch.object(m,'fetch_kev') as fetch:
            m.main(); fetch.assert_not_called()
    def test_preview_no_send(self):
        with patch.dict(m.os.environ,{'SECNEWS_MODE':'preview'}),patch.object(m,'fetch_kev',return_value=([],{})),patch.object(m,'collect_rss_candidates',return_value=[]),patch.object(m,'enrich_cve_facts'),patch.object(m,'send_telegram_blocks') as send,patch.dict(m.COLLECTION,{'rss_ok':1,'kev_ok':False}):
            m.main(); send.assert_not_called()
    def test_partial_delivery(self):
        today=datetime.datetime.now(m.KST).date().isoformat()
        items=[{'link':'https://example.com/a','title':'a','source':'s'},{'link':'https://example.com/b','title':'b','source':'s'}]
        with tempfile.TemporaryDirectory() as d,patch.object(m,'STATE_PATH',Path(d)/'state.json'),patch.dict(m.os.environ,{'SECNEWS_MODE':'production'}),patch.object(m,'fetch_kev',return_value=(items,{})),patch.object(m,'collect_rss_candidates',return_value=[]),patch.object(m,'enrich_cve_facts'),patch.object(m,'summarize',return_value=None),patch.dict(m.COLLECTION,{'rss_ok':1,'kev_ok':True}),patch.object(m,'send_telegram_blocks',side_effect=[None,None,RuntimeError('fail')]):
            with self.assertRaises(RuntimeError): m.main()
            self.assertEqual(m.load_history(),{m.news_key(items[0]):today})
    def test_model_order(self):
        with patch.object(m,'check_gemini_updates'):
            self.assertEqual(m.get_gemini_model_list(),m.FALLBACK_MODELS)
    def test_defang(self):
        self.assertNotIn('https://',m._esc('https://evil.test'))
        self.assertIn('[.]',m._esc('evil.test'))

if __name__=='__main__': unittest.main()
