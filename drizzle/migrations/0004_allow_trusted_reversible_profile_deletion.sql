CREATE OR REPLACE FUNCTION public.protect_profile_active_status()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = public AS $function$
DECLARE trusted_owner name;
BEGIN
 IF NEW.is_active IS DISTINCT FROM OLD.is_active
    AND auth.role() IS DISTINCT FROM 'service_role'
    AND auth.uid() IS NOT NULL THEN
  SELECT pg_get_userbyid(proowner) INTO trusted_owner
   FROM pg_proc WHERE oid = 'public.request_record_deletion(text,uuid)'::regprocedure;
  IF current_user = trusted_owner
     AND public.has_role(auth.uid(), 'admin'::public.app_role) IS TRUE
     AND NEW.deleted_at IS DISTINCT FROM OLD.deleted_at
     AND (NEW.deleted_at IS NULL OR NEW.is_active = false) THEN
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Account status may only be changed through account management' USING ERRCODE = '42501';
 END IF;
 RETURN NEW;
END;
$function$;