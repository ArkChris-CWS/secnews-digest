import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import main as m

CID = 'CVE-2026-142748'


def stories():
    return [
        {'source':'The Hacker News','title':'Self-Spreading Worm Exploits Critical ASP.NET RCE Flaw to Infect Microsoft IIS Servers',
         'content':f'Cybersecurity researchers have disclosed details of a self-spreading worm that exploits the newly patched critical Microsoft ASP.NET flaw to breach vulnerable servers. The worm, according to ESET, exploits {CID}.',
         'content_type':'fulltext','link':'https://thehackernews.com/2026/12/article.html'},
        {'source':'BleepingComputer','title':'Hackers automate NemesIIS exploitation with self-spreading malware',
         'content':f'New attacks are using self-spreading malware to scan for and exploit Microsoft IIS and ASP.NET systems vulnerable to the critical NemesIIS vulnerability tracked as {CID}.',
         'content_type':'fulltext','link':'https://www.bleepingcomputer.com/news/security/article/'}]


class V15Tests(unittest.TestCase):
    def enrich(self, items, cache=None, kev=None):
        with patch.object(m, 'epss_lookup_bulk', return_value={}), patch.object(m, '_load_cache', return_value=cache or {}), patch.object(m, '_save_cache'), patch.object(m,'nvd_lookup'):
            m.enrich_cve_facts(items, kev or {})

    def test_body_primary_and_group(self):
        items=stories()
        self.assertEqual([m.lead_cves(it) for it in items], [{CID},{CID}])
        self.enrich(items,{CID:{'in_nvd':True,'score':9.8,'product':'microsoft asp.net', 'official_description':'ASP.NET vulnerability affecting IIS.'}})
        self.assertTrue(all(m._max_score(it)==9.8 for it in items))
        group=m.group_related_news(items)
        self.assertEqual(len(group),1)
        self.assertEqual(len(group[0]['_related_articles']),1)
        self.assertIn('관련 보도',m.fallback_blocks(group,'2026-12-15')[1])

    def test_no_official_anchor_no_promotion(self):
        items=stories()
        self.enrich(items,{CID:{'in_nvd':True,'score':9.8,'product':'unrelated database'}})
        for it in items:
            self.assertEqual(it['_related_cves'],[CID])
            self.assertIsNone(m.risk_level(it))

    def test_no_official_record_no_promotion(self):
        items=stories()
        self.enrich(items)
        self.assertTrue(all(not it.get('_cve_recs') for it in items))

    def test_incidental_reference_not_promoted(self):
        for title,body in [
            ('Vite flaw discovered',f'Vite has a vulnerability. Another product is tracked as {CID}.'),
            ('Vite flaw possibly tied to outage',f'Vite vulnerability tracked as {CID}.'),
            ('Vite outage leaves customers offline',f'Vite vulnerability tracked as {CID}.'),
            ('Vite flaw exploited',f'Vite vulnerability tracked as {CID}. Another CVE-2026-1234 was reported.'),
            ('Vite flaw exploited',f'It is unclear whether Vite exploits {CID}.')]:
            with self.subTest(title=title,body=body):
                self.assertEqual(m.lead_cves({'title':title,'content':body}),set())

    def test_official_kev_anchor(self):
        item=stories()[0]
        self.enrich([item],kev={CID:{'added':'2026-12-15','ransomware':False,'official_text':'Microsoft ASP.NET vulnerability'}})
        self.assertTrue(m._is_kev(item))

    def test_kisa_explicit_notices(self):
        item={'source':'KISA 보안공지','title':'SolarWinds 제품 보안 업데이트 권고','content':'SolarWinds Web Help Desk에서 발생하는 취약점(CVE-2026-28333)\nSolarWinds 제품 취약점(CVE-2026-28334)\n참고 다른 취약점(CVE-2026-9999)'}
        self.assertEqual(m.official_notice_cves(item),{'CVE-2026-28333','CVE-2026-28334'})

    def test_filter_and_rank(self):
        for title in ['인텔리빅스, SKT와 피지컬 AI 기반 산업안전 관제 실증 성공','한화비전, 2026 파트너스 데이 개최','경기대 경호보안학과, AI 시대 보안 해법 모색','Microsoft warns of freezes, performance issues on PCs without TPM']:
            self.assertTrue(m.editorial_excluded({'title':title,'source':'보안뉴스'}),title)
        self.assertFalse(m.editorial_excluded({'title':'파트너스 데이에서 공개된 취약점 공격','source':'보안뉴스'}))
        self.assertFalse(m.editorial_excluded({'title':'학술 워크숍','source':'KISA 보안공지'}))
        items=[{'title':'금융 정책 논의'},{'title':'Critical ASP.NET flaw exploited'}]
        self.assertEqual(m.select_news(items)[0],items[1])

    def test_batch_retry_keeps_valid_ids(self):
        items=[{'title':f'Article {i}','content':'body'} for i in range(4)]
        calls=[]
        def api(model,payload,read_timeout=60):
            rows=json.loads(payload); calls.append(len(rows))
            if len(calls)==1: return '{bad json'
            return json.dumps({'items':[{'article_id':r['article_id'],'summary':'요약'} for r in rows]})
        with patch.dict(m.os.environ,{'GEMINI_API_KEY':'not-a-real-key'}),patch.object(m,'get_gemini_model_list',return_value=['approved-test']),patch.object(m,'_call_gemini',side_effect=api):
            raw=m.summarize(items)
        self.assertEqual(calls,[4,2,2])
        self.assertTrue(m.valid_digest(m.parse_digest(raw),{x['article_id'] for x in items}))
        self.assertEqual(m.LAST_SUCCESS_MODEL['name'],'approved-test')

    def test_split_wrong_id_rejected(self):
        rows=[{'article_id':'NEWS-0001'}]
        with patch.object(m,'_call_gemini',return_value=json.dumps({'items':[{'article_id':'NEWS-9999','summary':'bad'}]})):
            self.assertIsNone(m._retry_small_batches('approved-test',rows,m.time.monotonic()+60))

    def test_429_no_same_model_retry(self):
        items=[{'title':'Article','content':'body'}]
        def api(model,payload,read_timeout=60):
            if model=='a': raise m.GeminiAPIError(429)
            return json.dumps({'items':[{'article_id':'NEWS-0001','summary':'요약'}]})
        with patch.dict(m.os.environ,{'GEMINI_API_KEY':'not-a-real-key'}),patch.object(m,'get_gemini_model_list',return_value=['a','b']),patch.object(m,'_call_gemini',side_effect=api) as call:
            self.assertIsNotNone(m.summarize(items));self.assertEqual(call.call_count,2)

    def test_all_models_503(self):
        items=[{'title':'Article','content':'body'}]
        with patch.dict(m.os.environ,{'GEMINI_API_KEY':'not-a-real-key'}),patch.object(m,'get_gemini_model_list',return_value=['a','b']),patch.object(m,'_call_gemini',side_effect=m.GeminiAPIError(503)) as call,patch.object(m.time,'sleep'):
            self.assertIsNone(m.summarize(items))
            self.assertEqual(call.call_count,6)
            self.assertIsNone(m.LAST_SUCCESS_MODEL['name'])

    def test_cutoff_and_manual(self):
        before=datetime.datetime(2026,12,16,7,39,tzinfo=m.KST)
        after=before.replace(minute=40)
        self.assertTrue(m.defer_ai_fallback('production',before,'schedule'))
        self.assertFalse(m.defer_ai_fallback('production',after,'schedule'))
        self.assertFalse(m.defer_ai_fallback('production',before,'workflow_dispatch'))
        self.assertFalse(m.defer_ai_fallback('test',before,'schedule'))

    def test_defer_does_not_send_or_mark_complete(self):
        item={'title':'Critical bug','link':'https://thehackernews.com/a','source':'The Hacker News'}
        with tempfile.TemporaryDirectory() as d,patch.object(m,'STATE_PATH',Path(d)/'state.json'),patch.dict(m.os.environ,{'SECNEWS_MODE':'production'}),patch.object(m,'fetch_kev',return_value=([item],{})),patch.object(m,'collect_rss_candidates',return_value=[]),patch.object(m,'enrich_cve_facts'),patch.object(m,'summarize',return_value=None),patch.object(m,'defer_ai_fallback',return_value=True),patch.dict(m.COLLECTION,{'rss_ok':1,'kev_ok':True}),patch.object(m,'send_telegram_blocks') as send:
            with self.assertRaisesRegex(RuntimeError,'발송 안 함'): m.main()
            send.assert_not_called(); self.assertEqual(m.load_history(),{})

    def test_fallback_cutoff_sends_once(self):
        item={'title':'Critical bug','link':'https://thehackernews.com/a','source':'The Hacker News'}
        with tempfile.TemporaryDirectory() as d,patch.object(m,'STATE_PATH',Path(d)/'state.json'),patch.dict(m.os.environ,{'SECNEWS_MODE':'production'}),patch.object(m,'fetch_kev',return_value=([item],{})),patch.object(m,'collect_rss_candidates',return_value=[]),patch.object(m,'enrich_cve_facts'),patch.object(m,'summarize',return_value=None),patch.object(m,'defer_ai_fallback',return_value=False),patch.dict(m.COLLECTION,{'rss_ok':1,'kev_ok':True}),patch.object(m,'send_telegram_blocks') as send:
            m.main(); m.main()
            self.assertEqual(send.call_count,2);self.assertIn('completed',m.load_history())

    def test_excerpt(self):
        text='This is a complete sentence that describes the issue accurately. '+('Other details '*40)
        out=m.fallback_excerpt(text)
        self.assertLessEqual(len(out),220);self.assertIn('원문 확인',out);self.assertTrue(out.startswith('This is a complete sentence'))
        self.assertEqual(m.fallback_excerpt('Short.'),'Short.')

if __name__=='__main__': unittest.main()
