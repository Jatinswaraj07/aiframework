CREATE POLICY "scan_files_insert_own" ON storage.objects FOR INSERT TO authenticated
WITH CHECK (bucket_id = 'phishing-scans' AND (storage.foldername(name))[1] = auth.uid()::text);
CREATE POLICY "scan_files_select_own" ON storage.objects FOR SELECT TO authenticated
USING (bucket_id = 'phishing-scans' AND ((storage.foldername(name))[1] = auth.uid()::text OR public.has_role(auth.uid(),'admin')));
CREATE POLICY "scan_files_delete_own" ON storage.objects FOR DELETE TO authenticated
USING (bucket_id = 'phishing-scans' AND (storage.foldername(name))[1] = auth.uid()::text);