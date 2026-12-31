package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class Main {
    private Main() {}

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        if (args.length == 0) {
            usage();
            return 2;
        }
        return switch (args[0]) {
            case "--help", "-h" -> {
                usage();
                yield 0;
            }
            case "--version" -> {
                System.out.println("aic 0.1.0");
                yield 0;
            }
            case "compile" -> compile(args);
            case "run", "inspect", "verify" -> normal(args);
            default -> {
                print(new AicException("E_USAGE", "expected compile command"));
                usage();
                yield 2;
            }
        };
    }

    private static int normal(String[] args) {
        String command = args[0].toUpperCase(Locale.ROOT);
        if(command.equals("RUN")&&r8RunSelected(args))return runR8(args);
        var required = switch (command) {
            case "RUN" -> Set.of("--request", "--result-dir");
            case "INSPECT" -> Set.of("--result");
            default -> Set.of("--result", "--execution-profile");
        };
        Map<String, Path> paths;
        try {
            paths = paths(args, required);
        } catch (IllegalArgumentException e) {
            String expectation = switch (command) {
                case "RUN" -> "expected --request and --result-dir";
                case "INSPECT" -> "expected --result";
                default -> "expected --result and --execution-profile";
            };
            return printInvocation(AICompiler.usage(command, expectation));
        }
        AICompiler.Invocation invocation = switch (command) {
            case "RUN" -> AICompiler.run(paths.get("--request"), paths.get("--result-dir"));
            case "INSPECT" -> AICompiler.inspect(paths.get("--result"));
            default -> AICompiler.verify(paths.get("--result"), paths.get("--execution-profile"));
        };
        return printInvocation(invocation);
    }

    private static boolean r8RunSelected(String[] args){
        for(int i=1;i<args.length;i++)if(Set.of("--request-text","--context","--authorization","--api-version").contains(args[i]))return true;
        for(int i=1;i+1<args.length;i+=2)if(args[i].equals("--request")){
            try{return R8RunController.recognizedEnvelope(Path.of(args[i+1]));}catch(InvalidPathException failure){return false;}
        }
        return false;
    }
    private static int runR8(String[] args){
        Set<String> accepted=Set.of("--request","--request-text","--context","--result-dir","--authorization","--api-version");
        Map<String,String> options=new HashMap<>();
        for(int i=1;i<args.length;i+=2){
            if(!accepted.contains(args[i])||i+1>=args.length||args[i+1].isEmpty()||args[i+1].startsWith("--")||options.putIfAbsent(args[i],args[i+1])!=null)
                return printRunResult(R8RunController.invalidUsage("Unexpected, duplicate or incomplete R8 RUN option"));
        }
        boolean raw=options.containsKey("--request-text")||options.containsKey("--context");
        if(!options.containsKey("--result-dir")||!"2".equals(options.getOrDefault("--api-version","2"))
                ||raw&&(!options.containsKey("--request-text")||!options.containsKey("--context")||options.containsKey("--request"))
                ||!raw&&!options.containsKey("--request"))return printRunResult(R8RunController.invalidUsage("R8 RUN requires one raw/context or confirmed request input and a result directory"));
        return printRunResult(R8RunController.cli(options));
    }
    private static int printRunResult(RunResult result){
        for(Map<String,Object> diagnostic:result.diagnostics())print(new AicException(Json.text(diagnostic.get("code")),Json.text(diagnostic.get("message"))));
        System.out.writeBytes(Json.bytes(result.response()));System.out.println();return result.exitCode();
    }

    private static int printInvocation(AICompiler.Invocation invocation) {
        for (Object item : Wire.list(invocation.response(), "diagnostics")) {
            var diagnostic = Json.object(item);
            print(new AicException(Wire.str(diagnostic, "code"), Wire.str(diagnostic, "message")));
        }
        System.out.writeBytes(Json.bytes(invocation.response()));
        System.out.println();
        return invocation.exitCode();
    }

    private static Map<String, Path> paths(String[] args, Set<String> required) {
        Map<String, Path> paths = new HashMap<>();
        for (int i = 1; i < args.length; i += 2) {
            if (!required.contains(args[i]) || paths.containsKey(args[i]) || i + 1 == args.length
                    || args[i + 1].isEmpty() || args[i + 1].startsWith("--")) {
                throw new IllegalArgumentException("unexpected arguments");
            }
            paths.put(args[i], Path.of(args[i + 1]));
        }
        if (!paths.keySet().equals(required)) throw new IllegalArgumentException("missing arguments");
        return paths;
    }

    private static final Set<String> R8_COMPILE_REQUIRED=Set.of("--target","--format","--semantic-profile","--optimization-profile",
            "--resource-profile","--authorization","--emit","-o");
    private static final Set<String> R8_COMPILE_OPTIONAL=Set.of("--source-kind","--import-lock","--link-options","--api-version");
    private static boolean r8CompileSelected(String[] args){
        for(int i=1;i<args.length;i++){
            if(args[i].equals("--"))break;
            if((R8_COMPILE_REQUIRED.contains(args[i])&&!Set.of("--target","-o").contains(args[i]))||R8_COMPILE_OPTIONAL.contains(args[i]))return true;
        }
        return false;
    }
    private static int compileR8(String[] args){
        Map<String,String> options=new HashMap<>();String source=null;boolean flags=true;
        for(int i=1;i<args.length;i++){
            String arg=args[i];
            if(flags&&arg.equals("--")){flags=false;continue;}
            if(flags&&(R8_COMPILE_REQUIRED.contains(arg)||R8_COMPILE_OPTIONAL.contains(arg))){
                if(i+1>=args.length||args[i+1].isEmpty()||args[i+1].startsWith("--")||options.containsKey(arg))
                    return printCompileResult(R8DirectCompileController.invalidUsage("Missing or duplicate R8 compile option value"));
                options.put(arg,args[++i]);continue;
            }
            if(arg.isEmpty()||source!=null||flags&&arg.startsWith("-")&&!arg.equals("-"))
                return printCompileResult(R8DirectCompileController.invalidUsage("Unexpected R8 compile argument"));
            source=arg;
        }
        if(source==null||!options.keySet().containsAll(R8_COMPILE_REQUIRED)||!"2".equals(options.getOrDefault("--api-version","2"))
                ||!Set.of("symbol","bundle").contains(options.getOrDefault("--source-kind","symbol")))
            return printCompileResult(R8DirectCompileController.invalidUsage("Incomplete R8 compile request or unsupported explicit version/source kind"));
        return printCompileResult(R8DirectCompileController.cli(options,source));
    }
    private static int printCompileResult(CompileResult result){
        for(Map<String,Object> diagnostic:result.diagnostics())print(new AicException(Json.text(diagnostic.get("code")),Json.text(diagnostic.get("message"))));
        System.out.writeBytes(Json.canonicalBytes(result.response(),16_777_216L));return result.exitCode();
    }

    private static int compile(String[] args) {
        if(r8CompileSelected(args))return compileR8(args);
        try {
            String target = null;
            Path input = null;
            Path output = null;
            boolean options = true;
            for (int i = 1; i < args.length; i++) {
                String argument = args[i];
                if (options && argument.equals("--")) {
                    options = false;
                } else if (options && argument.equals("--target")) {
                    if (target != null) throw new AicException("E_USAGE", "--target may be specified only once");
                    if (++i == args.length) throw new AicException("E_USAGE", "--target requires a value");
                    target = args[i];
                } else if (options && argument.equals("-o")) {
                    if (output != null) throw new AicException("E_USAGE", "-o may be specified only once");
                    if (++i == args.length) throw new AicException("E_USAGE", "-o requires a path");
                    output = Path.of(args[i]);
                } else if (input == null) {
                    if (options && argument.startsWith("-")) {
                        throw new AicException("E_USAGE", "unknown option; use -- before an input path beginning with '-'");
                    }
                    input = Path.of(argument);
                } else {
                    throw new AicException("E_USAGE", "unexpected extra argument");
                }
            }
            if (target == null || input == null || output == null) {
                print(new AicException("E_USAGE", "target, input, and -o are required"));
                usage();
                return 2;
            }
            if (input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize())
                    || Files.exists(output) && Files.isSameFile(input, output)) {
                throw new AicException("E_OUTPUT", "input and output paths must differ");
            }
            byte[] source = new byte[Native.MAX_SOURCE_BYTES + 1];
            int length = 0;
            try (var stream = Files.newInputStream(input)) {
                // Inputs may be pipes. Read a bounded prefix without seeking or waiting for EOF on overflow.
                while (length < source.length) {
                    int count = stream.read(source, length, source.length - length);
                    if (count == -1) break;
                    length += count;
                }
            }
            AICompiler.compile(length == source.length ? source : Arrays.copyOf(source, length), target, output);
            System.out.println("wrote ELF64 ET_REL object for " + target);
            return 0;
        } catch (AicException e) {
            print(e);
        } catch (IOException e) {
            print(new AicException("E_INPUT", "could not read source: " + e.getMessage()));
        } catch (InvalidPathException e) {
            print(new AicException("E_USAGE", "invalid path"));
        }
        return 2;
    }

    private static void print(AicException error) {
        System.err.println(error.diagnostic());
    }

    private static void usage() {
        System.out.println("Usage: aic compile --target x86_64-linux-gnu INPUT -o OUTPUT");
        System.out.println("       aic run --request REQUEST_JSON --result-dir DIRECTORY");
        System.out.println("       aic inspect --result RESULT_JSON");
        System.out.println("       aic verify --result RESULT_JSON --execution-profile PROFILE_JSON");
        System.out.println("       aic --version");
    }
}
