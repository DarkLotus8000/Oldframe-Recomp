using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;

if (args.Length != 2)
{
    Console.Error.WriteLine("usage: winmd-export <Windows.Win32.winmd> <output.json>");
    return 2;
}
using var stream = File.OpenRead(args[0]);
using var pe = new PEReader(stream);
var reader = pe.GetMetadataReader();
var provider = new TypeProvider(reader);
var methods = new List<object>();
foreach (var typeHandle in reader.TypeDefinitions)
{
    var type = reader.GetTypeDefinition(typeHandle);
    var owner = provider.FullName(type.Namespace, type.Name);
    foreach (var methodHandle in type.GetMethods())
    {
        var method = reader.GetMethodDefinition(methodHandle);
        if ((method.Attributes & System.Reflection.MethodAttributes.PinvokeImpl) == 0)
            continue;
        var import = method.GetImport();
        var signature = method.DecodeSignature(provider, (object?)null);
        var parameters = method.GetParameters()
            .Select(handle => reader.GetParameter(handle))
            .Where(parameter => parameter.SequenceNumber != 0)
            .OrderBy(parameter => parameter.SequenceNumber)
            .Select(parameter => new
            {
                sequence = parameter.SequenceNumber,
                name = reader.GetString(parameter.Name),
                attributes = parameter.Attributes.ToString(),
                type = signature.ParameterTypes[parameter.SequenceNumber - 1],
                custom_attributes = AttributeNames(reader, parameter.GetCustomAttributes()),
            }).ToArray();
        methods.Add(new
        {
            owner,
            name = reader.GetString(method.Name),
            native_name = reader.GetString(import.Name),
            module = reader.GetString(reader.GetModuleReference(import.Module).Name),
            import_attributes = import.Attributes.ToString(),
            signature_calling_convention = signature.Header.CallingConvention.ToString(),
            return_type = signature.ReturnType,
            parameters,
            custom_attributes = AttributeNames(reader, method.GetCustomAttributes()),
        });
    }
}
var options = new JsonSerializerOptions { WriteIndented = false };
File.WriteAllText(args[1], JsonSerializer.Serialize(new { methods }, options) + "\n");
Console.WriteLine(JsonSerializer.Serialize(new { methods = methods.Count }));
return 0;

static string[] AttributeNames(MetadataReader reader, CustomAttributeHandleCollection handles)
{
    return handles.Select(handle =>
    {
        var attribute = reader.GetCustomAttribute(handle);
        EntityHandle owner = attribute.Constructor.Kind switch
        {
            HandleKind.MethodDefinition => reader.GetMethodDefinition(
                (MethodDefinitionHandle)attribute.Constructor).GetDeclaringType(),
            HandleKind.MemberReference => reader.GetMemberReference(
                (MemberReferenceHandle)attribute.Constructor).Parent,
            _ => default,
        };
        return TypeName(reader, owner);
    }).Where(name => name.Length != 0).ToArray();
}

static string TypeName(MetadataReader reader, EntityHandle handle)
{
    return handle.Kind switch
    {
        HandleKind.TypeDefinition => DefinitionName(reader.GetTypeDefinition((TypeDefinitionHandle)handle)),
        HandleKind.TypeReference => ReferenceName(reader.GetTypeReference((TypeReferenceHandle)handle)),
        _ => "",
    };
    string DefinitionName(TypeDefinition type) => Join(type.Namespace, type.Name);
    string ReferenceName(TypeReference type) => Join(type.Namespace, type.Name);
    string Join(StringHandle space, StringHandle name) =>
        string.IsNullOrEmpty(reader.GetString(space)) ? reader.GetString(name) :
        reader.GetString(space) + "." + reader.GetString(name);
}

sealed class TypeProvider : ISignatureTypeProvider<string, object?>
{
    private readonly MetadataReader reader;
    public TypeProvider(MetadataReader reader) => this.reader = reader;
    public string FullName(StringHandle space, StringHandle name)
    {
        var prefix = reader.GetString(space);
        return string.IsNullOrEmpty(prefix) ? reader.GetString(name) :
            prefix + "." + reader.GetString(name);
    }
    public string GetArrayType(string elementType, ArrayShape shape) =>
        elementType + "[" + new string(',', shape.Rank - 1) + "]";
    public string GetByReferenceType(string elementType) => elementType + "&";
    public string GetFunctionPointerType(MethodSignature<string> signature) =>
        $"fnptr[{signature.Header.CallingConvention}]({string.Join(",", signature.ParameterTypes)})->{signature.ReturnType}";
    public string GetGenericInstantiation(string genericType, System.Collections.Immutable.ImmutableArray<string> typeArguments) =>
        genericType + "<" + string.Join(",", typeArguments) + ">";
    public string GetGenericMethodParameter(object? context, int index) => "!!" + index;
    public string GetGenericTypeParameter(object? context, int index) => "!" + index;
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;
    public string GetPinnedType(string elementType) => elementType;
    public string GetPointerType(string elementType) => elementType + "*";
    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode.ToString();
    public string GetSZArrayType(string elementType) => elementType + "[]";
    public string GetTypeFromDefinition(MetadataReader metadata, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var type = metadata.GetTypeDefinition(handle);
        return FullName(type.Namespace, type.Name);
    }
    public string GetTypeFromReference(MetadataReader metadata, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var type = metadata.GetTypeReference(handle);
        return FullName(type.Namespace, type.Name);
    }
    public string GetTypeFromSpecification(MetadataReader metadata, object? context,
                                           TypeSpecificationHandle handle, byte rawTypeKind) =>
        metadata.GetTypeSpecification(handle).DecodeSignature(this, context);
}
