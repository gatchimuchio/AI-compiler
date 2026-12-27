package aic;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Explicit runtime authority; model output cannot issue this grant. */
final class R8Policy {
    enum Action { READ_INPUT, WRITE_STAGING, COMMIT_ARTIFACT, MODEL_INTAKE, MODEL_GENERATE,
        MODEL_EDIT, MODEL_REPAIR, LINK, SIGN, EXECUTE, OBSERVE_EFFECT, INSPECT, VERIFY }
    enum RootAccess { READ_ONLY, CREATE_PRIVATE, COMMIT_DESTINATION }

    record Root(Path path, RootAccess access, String stableIdentity, String approvalRef) {
        Root {
            Objects.requireNonNull(path); Objects.requireNonNull(access);
            if (!path.isAbsolute() || !path.normalize().equals(path) || stableIdentity.isEmpty() || approvalRef.isEmpty())
                throw new AicException("E_PERMISSION","Invalid actual root binding");
        }
        Path resolve(Path relative,boolean existing) {
            if (relative.isAbsolute() || !relative.normalize().equals(relative) || relative.startsWith(".."))
                throw new AicException("E_PERMISSION","Root-relative path required");
            Path result=path.resolve(relative).normalize();
            if (!result.startsWith(path)) throw new AicException("E_PERMISSION","Path escapes approved root");
            verifyIdentity(this);
            noFollow(result,existing);
            verifyIdentity(this);
            return result;
        }
    }

    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;

    static Root captureRoot(Path path,RootAccess access,String approvalRef) {
        if (!path.isAbsolute() || !path.equals(path.normalize()))
            throw new AicException("E_PERMISSION","Exact absolute root required");
        noFollow(path,true);
        if (!Files.isDirectory(path,NOFOLLOW)) throw new AicException("E_PERMISSION","Root is not a directory");
        return new Root(path,access,identity(path),approvalRef);
    }

    static void verifyIdentity(Root root) {
        noFollow(root.path(),true);
        if (!Files.isDirectory(root.path(),NOFOLLOW) || !identity(root.path()).equals(root.stableIdentity()))
            throw new AicException("E_PERMISSION","Approved root identity changed");
    }

    static String stableFileIdentity(Path path) {
        if (!path.isAbsolute() || !path.equals(path.normalize()))
            throw new AicException("E_PERMISSION","Exact absolute file identity required");
        noFollow(path,true);
        if (!Files.isRegularFile(path,NOFOLLOW))
            throw new AicException("E_PERMISSION","Actual regular file required");
        return identity(path);
    }

    private static String identity(Path path) {
        return R8FileIdentity.identity(path);
    }

    private static void noFollow(Path absolute,boolean existing) {
        try {
            Path part=absolute.getRoot();
            if (part==null) throw new AicException("E_PERMISSION","Absolute path required");
            for (Path segment:absolute) {
                part=part.resolve(segment);
                BasicFileAttributes a;
                try { a=Files.readAttributes(part,BasicFileAttributes.class,NOFOLLOW); }
                catch(NoSuchFileException e) {
                    if (existing || !part.equals(absolute))
                        throw new AicException("E_PERMISSION","Required approved path unavailable");
                    return;
                }
                if (a.isSymbolicLink() || a.isOther() || !part.equals(part.toRealPath()))
                    throw new AicException("E_PERMISSION","Path alias, symbolic link or reparse rejected");
                if (!part.equals(absolute) && !a.isDirectory())
                    throw new AicException("E_PERMISSION","Path parent not a directory");
            }
        } catch(IOException|UnsupportedOperationException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Path identity could not be established");
        }
    }

    record ApprovalKey(String recordId,String digest,String authority,String purpose) {}
    record ApprovalEvidence(byte[] bytes,String authorizationDigest,String scopeRole,String sourceIdentity) {
        ApprovalEvidence { bytes=bytes.clone(); Objects.requireNonNull(sourceIdentity); }
        @Override public byte[] bytes() { return bytes.clone(); }
    }
    /** Implemented by the trusted operator/registered approval acquisition boundary, never a model adapter. */
    interface ApprovalResolver {
        ApprovalEvidence resolve(ApprovalKey expected, byte[] exactAuthorization, String scopeRole);
    }
    private static String verifiedApproval(Object value,byte[] authorization,String role,ApprovalResolver resolver) {
        Map<String,Object> m=Json.object(value);
        R8Schema.ofAsset("DP20_AuthorizationResource.draft.schema.json").validate("ApprovalRef",m);
        ApprovalKey key=new ApprovalKey(Json.text(m.get("record_id")),Json.text(m.get("sha256")),
                Json.text(m.get("authority")),Json.text(m.get("purpose")));
        ApprovalEvidence actual=resolver.resolve(key,authorization.clone(),role);
        if (actual==null || actual.sourceIdentity().isBlank()) throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual approval unavailable");
        if (!key.digest().equals(sha(actual.bytes())) || !sha(authorization).equals(actual.authorizationDigest())
                || !role.equals(actual.scopeRole()))
            throw new AicException("E_PERMISSION","Approval identity or granted scope mismatch");
        return key.recordId()+"#"+key.digest();
    }
    record Endpoint(String providerId, String endpoint, Map<String,Object> modelProfile, Set<Action> actions) {
        Endpoint { modelProfile=Map.copyOf(modelProfile);actions=Set.copyOf(actions); }
    }
    record EffectPermit(String effectId,String serviceId,Set<String> operationIds,Set<String> resourceIds,
                        long maxUses,long maxBytes,boolean irreversible) {
        EffectPermit { operationIds=Set.copyOf(operationIds);resourceIds=Set.copyOf(resourceIds); }
    }
    static final class Grant {
        private final String authorizationId, taskId;
        private final String authorizationDigest;
        private final R8Product.Operation operation;
        private final R8Product.Host host;
        private final R8Product.Target target;
        private final long revision;
        private final Instant expiry;
        private final Set<Action> actions;
        private final List<Root> roots;
        private final List<Endpoint> endpoints;
        private final List<EffectPermit> effects;
        private final R8Budget.Profile profile;
        private Grant(String authorizationId,String taskId,long revision,Instant expiry,Set<Action> actions,
                      List<Root> roots,List<Endpoint> endpoints,List<EffectPermit> effects,R8Budget.Profile profile,
                      String authorizationDigest,R8Product.Operation operation,R8Product.Host host,R8Product.Target target) {
            this.authorizationId=authorizationId;this.taskId=taskId;this.revision=revision;this.expiry=expiry;
            this.actions=Set.copyOf(actions);this.roots=List.copyOf(roots);
            this.endpoints=List.copyOf(endpoints);this.effects=List.copyOf(effects);this.profile=profile;
            this.authorizationDigest=authorizationDigest;this.operation=operation;this.host=host;this.target=target;
        }
        String authorizationId(){return authorizationId;} String taskId(){return taskId;}
        String authorizationDigest(){return authorizationDigest;}
        R8Product.Operation operation(){return operation;}
        R8Product.Host host(){return host;}
        R8Product.Target target(){return target;}
        long revision(){return revision;} Instant expiry(){return expiry;}
        R8Budget.Profile profile(){return profile;}
        Set<Action> permittedActions(){return actions;}
        List<EffectPermit> effectPermits(){return effects;}
        List<Endpoint> modelEndpoints(){return endpoints;}
        private void requireCurrent() {
            if (!Instant.now().isBefore(expiry)) throw new AicException("E_DEADLINE","Authorization expired");
        }
        void require(Action action) {
            requireCurrent();
            if (!actions.contains(action)) throw new AicException("E_PERMISSION","Action outside granted scope: "+action);
        }

        Path requireRoot(RootAccess access,Path absolute,boolean existing) {
            approvedRoot(access,absolute,existing);
            return absolute;
        }

        Root approvedRoot(RootAccess access,Path absolute,boolean existing) {
            requireCurrent();
            if (!absolute.isAbsolute() || !absolute.equals(absolute.normalize()))
                throw new AicException("E_PERMISSION","Absolute approved path required");
            Root selected=null;
            for (Root root:roots) {
                if (root.access()==access && absolute.startsWith(root.path())
                        && (selected==null || root.path().getNameCount()>selected.path().getNameCount())) selected=root;
            }
            if (selected==null) throw new AicException("E_PERMISSION","Requested path outside granted root");
            selected.resolve(selected.path().relativize(absolute),existing);
            return selected;
        }
        Set<String> coveringRootIdentities(RootAccess access,Path absolute,boolean existing) {
            requireRoot(access,absolute,existing);
            return coveringRootIdentities(absolute);
        }
        Set<String> coveringRootIdentities(Path absolute) {
            requireCurrent();
            Set<String> result=new HashSet<>();
            for (Root root:roots) if (absolute.startsWith(root.path())) {
                verifyIdentity(root);result.add(root.stableIdentity());
            }
            if (result.isEmpty()) throw new AicException("E_PERMISSION","No actual covering root");
            return Set.copyOf(result);
        }
        Endpoint requireEndpoint(Action phase,String providerId,String endpoint,Map<String,Object> modelProfile) {
            require(phase);
            for (Endpoint e:endpoints) if (e.providerId().equals(providerId) && e.endpoint().equals(endpoint)
                    && e.modelProfile().equals(modelProfile) && e.actions().contains(phase)) return e;
            throw new AicException("E_PERMISSION","Endpoint/model/phase outside approved scope");
        }
        EffectPermit requireEffect(String effectId,String serviceId,String operationId,String resourceId) {
            require(Action.EXECUTE);
            for (EffectPermit e:effects) if (e.effectId().equals(effectId) && e.serviceId().equals(serviceId)
                    && e.operationIds().contains(operationId) && (resourceId == null ? e.resourceIds().isEmpty() : e.resourceIds().contains(resourceId))) return e;
            throw new AicException("E_PERMISSION","External effect outside approved scope");
        }
        void requireEffectIds(String operationId,Set<String> effectIds) {
            requireCurrent();
            if(effectIds.isEmpty())return;
            require(Action.EXECUTE);
            Set<String> admitted=new HashSet<>();
            for(EffectPermit e:effects)if(e.operationIds().contains(operationId))admitted.add(e.effectId());
            if(!admitted.containsAll(effectIds))
                throw new AicException("E_PERMISSION","Effects outside operation authorization");
        }
    }

    static Grant authorize(byte[] authorizationBytes,byte[] resourceBytes,String taskId,long revision,
                           String subject,String purpose,R8Product.Operation operation,R8Product.Host host,
                           R8Product.Target target,Set<Action> requested,ApprovalResolver resolver) {
        Objects.requireNonNull(resolver);
        R8Budget.Profile reference=R8Budget.Profile.reference();
        if (authorizationBytes==null || resourceBytes==null
                || authorizationBytes.length>reference.cap("per_file_bytes")
                || resourceBytes.length>reference.cap("per_file_bytes")
                || (long)authorizationBytes.length+resourceBytes.length>reference.cap("aggregate_input_bytes"))
            throw new AicException("E_LIMIT","Authorization/resource input exceeds reference bound");
        Map<String,Object> auth=Json.object(Json.parse(authorizationBytes));
        Map<String,Object> resource=Json.object(Json.parse(resourceBytes));
        R8Schema.ofAsset("DP20_AuthorizationResource.draft.schema.json").validate("Authorization",auth);
        R8Budget.Profile profile=R8Budget.Profile.from(resource);
        if (!taskId.equals(auth.get("task_id")) || revision!=R8Budget.unsigned(auth.get("request_revision"))
                || !subject.equals(auth.get("subject")) || !purpose.equals(auth.get("purpose")))
            throw new AicException("E_PERMISSION","Authorization task/subject/purpose mismatch");
        Instant issued=Instant.parse(Json.text(auth.get("issued_at")));
        Instant expiry=Instant.parse(Json.text(auth.get("expires_at")));
        Instant resourceExpiry=Instant.parse(Json.text(resource.get("authorization_expiry")));
        Instant now=Instant.now();
        if (issued.isAfter(now) || !issued.isBefore(expiry) || !now.isBefore(expiry)
                || !now.isBefore(resourceExpiry)) throw new AicException("E_DEADLINE","Authorization period invalid");
        if (resourceExpiry.isBefore(expiry)) expiry=resourceExpiry;
        Map<String,Object> ref=Json.object(auth.get("resource_profile_ref"));
        if (!resource.get("id").equals(ref.get("id")) || !resource.get("version").equals(ref.get("version"))
                || !sha(resourceBytes).equals(ref.get("sha256")))
            throw new AicException("E_PERMISSION","Resource profile identity mismatch");
        checkRegistry(auth.get("target_registry_ref"),"DP24_FinalTargetRegistry.jsonl");
        checkRegistry(auth.get("host_registry_ref"),"DP24_FinalHostRegistry.jsonl");
        if (!Json.array(auth.get("allowed_host_ids")).contains(host.id)
                || target!=null && !Json.array(auth.get("allowed_target_ids")).contains(target.id))
            throw new AicException("E_PERMISSION","Host/target outside authorized scope");

        Set<Action> permitted=actions(auth.get("allowed_ops"));
        Set<Action> profileOps=actions(resource.get("allowed_ops"));
        Map<String,Object> opSets=Json.object(R8Product.current()
                .objectAsset("DP20_ReferenceResourceProfile.json").get("operation_sets"));
        Map<String,Object> op=Json.object(opSets.get(operation.name().toLowerCase(java.util.Locale.ROOT)));
        Set<Action> baseline=actions(op.get("baseline"));
        Set<Action> allowable=EnumSet.noneOf(Action.class);
        allowable.addAll(baseline);allowable.addAll(actions(op.get("conditional")));
        if (!requested.containsAll(baseline) || !permitted.containsAll(requested)
                || !profileOps.containsAll(requested) || !allowable.containsAll(requested))
            throw new AicException("E_PERMISSION","Operation permission does not cover exact requested action set");
        verifiedApproval(auth.get("approval_ref"),authorizationBytes,"AUTHORIZATION",resolver);
        verifiedApproval(resource.get("approval_ref"),authorizationBytes,"RESOURCE_PROFILE",resolver);
        Map<String,Map<String,Object>> approvedRoots=new LinkedHashMap<>();
        for (Object x:Json.array(resource.get("filesystem_roots"))) {
            Map<String,Object> r=Json.object(x);
            if (approvedRoots.putIfAbsent(Json.text(r.get("id")),r)!=null)
                throw new AicException("E_SCHEMA","Duplicate resource root identity");
        }

        List<Root> roots=new ArrayList<>();Set<String> rootIds=new HashSet<>();
        for (Object x:Json.array(auth.get("roots"))) {
            Map<String,Object> r=Json.object(x);String id=Json.text(r.get("id"));
            Map<String,Object> allowed=approvedRoots.get(id);
            if (!rootIds.add(id) || allowed==null || !r.get("canonical_path").equals(allowed.get("canonical_path"))
                    || !r.get("identity").equals(allowed.get("identity")) || !r.get("access").equals(allowed.get("access")))
                throw new AicException("E_PERMISSION","Actual root outside resource profile");
            verifiedApproval(allowed.get("approval_ref"),authorizationBytes,"PROFILE_ROOT:"+id,resolver);
            String approval=verifiedApproval(r.get("approval_ref"),authorizationBytes,"ROOT:"+id,resolver);
            Root root=captureRoot(Path.of(Json.text(r.get("canonical_path"))),
                    RootAccess.valueOf(Json.text(r.get("access"))),approval);
            if (!root.stableIdentity().equals(r.get("identity")))
                throw new AicException("E_PERMISSION","Actual root identity differs from approval");
            roots.add(root);
        }
        List<Endpoint> endpoints=new ArrayList<>();
        for (Object x:Json.array(auth.get("allowed_model_endpoints"))) {
            Map<String,Object> m=Json.object(x);String uri=Json.text(m.get("endpoint_uri"));
            URI parsed;
            try { parsed=URI.create(uri); }
            catch(IllegalArgumentException e) { throw new AicException("E_SCHEMA","Invalid endpoint identity"); }
            if (!parsed.isAbsolute() || parsed.getUserInfo()!=null)
                throw new AicException("E_PERMISSION","Endpoint identity is not admissible");
            endpoints.add(new Endpoint(Json.text(m.get("provider_id")),uri,
                    Json.object(m.get("model_profile_ref")),actions(m.get("allowed_operations"))));
        }

        List<EffectPermit> effects=new ArrayList<>();Set<String> effectIds=new HashSet<>();
        Set<String> services=new HashSet<>();
        for (Map<String,Object> s:R8Product.current().linesAsset("DP10_FinalServiceRegistry.jsonl"))
            services.add(Json.text(s.get("service_id")));
        for (Object x:Json.array(auth.get("allowed_effects"))) {
            Map<String,Object> m=Json.object(x);String id=Json.text(m.get("effect_id"));
            String service=Json.text(m.get("service_id"));
            if (!effectIds.add(id) || !services.contains(service))
                throw new AicException("E_PERMISSION","Effect identity or service unsupported");
            effects.add(new EffectPermit(id,service,strings(m.get("allowed_operations")),
                    strings(m.get("resource_ids")),R8Budget.unsigned(m.get("max_uses")),
                    R8Budget.unsigned(m.get("max_bytes")),Boolean.TRUE.equals(m.get("irreversible"))));
        }
        return new Grant(Json.text(auth.get("authorization_id")),taskId,revision,expiry,
                requested,roots,endpoints,effects,profile,sha(authorizationBytes),operation,host,target);
    }
    private static Set<Action> actions(Object x) {
        Set<Action> out=EnumSet.noneOf(Action.class);
        for (Object item:Json.array(x)) {
            Action action;
            try { action=Action.valueOf(Json.text(item)); }
            catch(IllegalArgumentException e) { throw new AicException("E_SCHEMA","Unknown action"); }
            if (!out.add(action)) throw new AicException("E_SCHEMA","Duplicate action");
        }
        return out;
    }
    private static Set<String> strings(Object x) {
        Set<String> result=new HashSet<>();
        for (Object o:Json.array(x)) if (!result.add(Json.text(o)))
            throw new AicException("E_SCHEMA","Duplicate scope identity");
        return Set.copyOf(result);
    }
    private static void checkRegistry(Object ref,String name) {
        Map<String,Object> r=Json.object(ref);byte[] actual=R8Product.current().asset(name);
        if (!sha(actual).equals(r.get("sha256")) || actual.length!=R8Budget.unsigned(r.get("size_bytes")))
            throw new AicException("E_PERMISSION","Actual registry identity mismatch: "+name);
    }
    private static String sha(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch(NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private R8Policy() {}
}
