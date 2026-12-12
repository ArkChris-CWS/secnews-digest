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

    def test_logitech_regression(self):
        cve = 'CVE-2026-142748'
        it = {'title':'Logitech Harmony cloud outage leaves TV remotes unusable for days',
              'content':f'It is unclear whether NemesIIS ({cve}) is linked to the outage.'}
        with patch.object(m, 'epss_lookup_bulk') as epss:
            m.enrich_cve_facts([it], {cve:{'added':'2026-12-09','ransomware':True}})
            epss.assert_not_called()
        self.assertFalse(m._is_kev(it))
        self.assertIsNone(m.risk_level(it))
        self.assertEqual(it['_related_cves'], [cve])
        block = m._item_block(0, it)
        self.assertNotIn('랜섬웨어', block)
        self.assertIn('위험도 미반영', block)

    def test_primary_alias_and_uncertainty(self):
        cid = 'CVE-2026-142748'
        self.assertEqual(m.primary_cves({'title':'NemesIIS flaw exploited', 'content':f'NemesIIS ({cid}) is being exploited.'}), {cid})
        self.assertEqual(m.primary_cves({'title':'네메시스 결함 공격', 'content':f'네메시스(NemesIIS, {cid}) 악용.'}), {cid})
        self.assertEqual(m.primary_cves({'title':'NemesIIS flaw possibly linked to outage', 'content':f'NemesIIS ({cid})'}), set())
        self.assertEqual(m.primary_cves({'title':'NemesIIS flaw', 'content':f'It is unclear whether NemesIIS ({cid}) is involved.'}), set())
        self.assertEqual(m.primary_cves({'title':cid+' - official listing','content_type':'kev'}), {cid})
        self.assertEqual(m.primary_cves({'title':'New vulnerability in product A','content':f'Another vulnerability ({cid}) affects product B.'}), set())

    def test_primary_not_related_rank(self):
        primary, related = 'CVE-2026-1234', 'CVE-2026-5678'
        it = {'title':primary+' flaw', 'content':f'Other reference: {related}'}
        cache = {primary:{'in_nvd':True,'score':5.0},related:{'in_nvd':True,'score':9.8}}
        with patch.object(m,'epss_lookup_bulk',return_value={}) as epss, patch.object(m,'_load_cache',return_value=cache), patch.object(m,'_save_cache'):
            m.enrich_cve_facts([it], {related:{'added':'2026-12-09','ransomware':True}})
        epss.assert_called_once_with({primary})
        self.assertEqual(m._max_score(it),5.0)
        self.assertFalse(m._is_kev(it))
        self.assertEqual(it['_related_cves'],[related])

    def test_group_links_and_multi_cve(self):
        cid='CVE-2026-1234'; rec={'cve':cid,'score':9.8,'kev':True}
        a={'title':'First','source':'BleepingComputer','link':'https://www.bleepingcomputer.com/news/a/','content_type':'fulltext','_cve_recs':[rec]}
        b={'title':'Second','source':'The Hacker News','link':'https://thehackernews.com/b','_cve_recs':[rec]}
        c=dict(b,title='Different',link='https://thehackernews.com/c',_cve_recs=[rec,{'cve':'CVE-2026-5678'}])
        items=m.group_related_news([a,b,c])
        self.assertEqual(len(items),2)
        self.assertEqual(items[0]['_related_articles'][0]['key'],m.news_key(b))
        self.assertIn(b['link'],m.fallback_blocks(items,'2026-12-12')[1])
        self.assertEqual(len(m.group_related_news([dict(a,_cve_recs=[]),dict(b,_cve_recs=[])])),2)

    def test_translated_title_and_attack(self):
        src={'article_id':'NEWS-0001','title':'ASP.NET flaw','content':'ASP.NET flaw','source':'BleepingComputer','link':'https://www.bleepingcomputer.com/news/a/'}
        row={'article_id':'NEWS-0001','title_ko':'ASP.NET 결함','summary':'ASP.NET 결함','attack':'T1234','principle':'ASP.NET 결함','action':'원문 확인'}
        out=m.merge_facts({'items':[row]},[src])['items'][0]
        self.assertEqual(out['attack'],'')
        self.assertEqual(out['title'],src['title'])
        msg=m._item_block(0,out)
        self.assertIn('ASP.NET',msg)
        self.assertNotIn('T1234',msg)
        self.assertNotIn('ATT&amp;CK',msg)
        self.assertIn(src['link'],msg)
        self.assertIn('evil[.]test',m._esc('evil.test',True))
        self.assertNotIn('evil.ASP.NET',m._esc('evil.ASP.NET',True))

    def test_format_preserves_order(self):
        a={'title':'first','_cve_recs':[]}; b={'title':'second','_cve_recs':[{'cve':'CVE-2026-1234','kev':True}]}
        blocks=m.format_blocks({'items':[a,b]},'2026-12-12')
        self.assertIn('first',blocks[1]); self.assertIn('second',blocks[2])

    def test_group_delivery_history(self):
        today=datetime.datetime.now(m.KST).date().isoformat()
        rec={'cve':'CVE-2026-1234','score':9.8,'kev':True}
        a={'title':'first','source':'BleepingComputer','link':'https://www.bleepingcomputer.com/news/a/','_cve_recs':[rec]}
        b={'title':'second','source':'The Hacker News','link':'https://thehackernews.com/b','_cve_recs':[rec]}
        with tempfile.TemporaryDirectory() as d, patch.object(m,'STATE_PATH',Path(d)/'state.json'), patch.dict(m.os.environ,{'SECNEWS_MODE':'production'}), patch.object(m,'fetch_kev',return_value=([a,b],{})),patch.object(m,'collect_rss_candidates',return_value=[]),patch.object(m,'enrich_cve_facts'),patch.object(m,'summarize',return_value=None),patch.dict(m.COLLECTION,{'rss_ok':1,'kev_ok':True}),patch.object(m,'send_telegram_blocks') as send:
            m.main()
            self.assertEqual(m.load_history(),{m.news_key(a):today,m.news_key(b):today,'completed':today})
            self.assertEqual(send.call_count,2)

if __name__=='__main__': unittest.main()
