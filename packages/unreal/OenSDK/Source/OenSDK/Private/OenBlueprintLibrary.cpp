#include "OenBlueprintLibrary.h"

#include "OenSha256.h"
#include "Dom/JsonObject.h"
#include "GenericPlatform/GenericPlatformHttp.h"
#include "HAL/PlatformMisc.h"
#include "HttpModule.h"
#include "Interfaces/IHttpRequest.h"
#include "Interfaces/IHttpResponse.h"
#include "Misc/ConfigCacheIni.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"

namespace
{
	// https://edge.caelaralabs.com/v1 redirects here. Calling it directly keeps the key on one host.
	const TCHAR* const OenApi = TEXT("https://api.caelaralabs.com");
	FString GOenApiKey, GOenBuilderId;

	using FOenDone = TFunction<void(const FOenAnswer&, const TSharedPtr<FJsonObject>&)>;

	TSharedPtr<FJsonObject> ParseObject(const FString& Text)
	{
		TSharedPtr<FJsonObject> Object;
		const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Text);
		return FJsonSerializer::Deserialize(Reader, Object) ? Object : nullptr;
	}

	FString JsonString(const FString& Text)
	{
		FString Out = TEXT("\"");
		for (const TCHAR C : Text)
		{
			if (C == TEXT('"') || C == TEXT('\\')) { Out.AppendChar(TEXT('\\')); Out.AppendChar(C); }
			else if (C < 32) { Out += FString::Printf(TEXT("\\u%04x"), static_cast<uint32>(C)); }
			else { Out.AppendChar(C); }
		}
		return Out + TEXT("\"");
	}

	void Send(const FString& Verb, const FString& Path, const FString& Body, bool bMetered, FOenDone Done)
	{
		if (!Path.StartsWith(TEXT("/v1/")))
		{
			FOenAnswer Answer;
			Answer.Error = TEXT("The path must start with /v1/.");
			Done(Answer, nullptr);
			return;
		}
		const TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
		Request->SetVerb(Verb);
		Request->SetURL(FString(OenApi) + Path);
		Request->SetTimeout(20.0f);
		Request->SetHeader(TEXT("Accept"), TEXT("application/json"));
		if (!Body.IsEmpty())
		{
			Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
			Request->SetContentAsString(Body);
		}
		if (bMetered)
		{
			const FString Key = GOenApiKey.IsEmpty() ? FPlatformMisc::GetEnvironmentVariable(TEXT("OEN_API_KEY")).TrimStartAndEnd() : GOenApiKey;
			FString Builder = GOenBuilderId;
			if (Builder.IsEmpty() && GConfig) { GConfig->GetString(TEXT("OenSDK"), TEXT("BuilderId"), Builder, GGameIni); }
			if (!Key.IsEmpty()) { Request->SetHeader(TEXT("X-Caelara-Key"), Key); }
			if (!Builder.IsEmpty()) { Request->SetHeader(TEXT("X-Builder-Id"), Builder); }
		}
		Request->OnProcessRequestComplete().BindLambda([Done](FHttpRequestPtr, FHttpResponsePtr Response, bool bConnected)
		{
			FOenAnswer Answer;
			TSharedPtr<FJsonObject> Object;
			if (bConnected && Response.IsValid())
			{
				Answer.Status = Response->GetResponseCode();
				Answer.Json = Response->GetContentAsString();
				const FString Left = Response->GetHeader(TEXT("X-Edge-Gas-Remaining"));
				if (Left.IsNumeric()) { Answer.EguRemaining = FCString::Atoi(*Left); }
				Object = ParseObject(Answer.Json);
			}
			if (Answer.Status == 0) { Answer.Error = TEXT("No answer."); }
			else if (Answer.Status == 402) { Answer.Error = TEXT("The 3 free live calls are used, or the key is empty. $1 buys 5,000 EGU once: https://caelaralabs.com/pass/"); }
			else if (Answer.Status != 200)
			{
				if (!Object.IsValid() || !Object->TryGetStringField(TEXT("message"), Answer.Error)) { Answer.Error = FString::Printf(TEXT("HTTP %d"), Answer.Status); }
			}
			Done(Answer, Answer.Status == 200 ? Object : nullptr);
		});
		Request->ProcessRequest();
	}
}

void UOenBlueprintLibrary::SetOenKeys(const FString& ApiKey, const FString& BuilderId)
{
	GOenApiKey = ApiKey.TrimStartAndEnd();
	GOenBuilderId = BuilderId.TrimStartAndEnd();
}

FString UOenBlueprintLibrary::OenSha256(const FString& Text)
{
	const FTCHARToUTF8 Utf8(*Text);
	char Hex[65];
	::OenSha256::Hex(reinterpret_cast<const uint8*>(Utf8.Get()), static_cast<size_t>(Utf8.Length()), Hex);
	return FString(ANSI_TO_TCHAR(Hex));
}

void UOenBlueprintLibrary::ResolveOenHandle(const FString& Handle, FOenHandleResolved OnResolved)
{
	FString Name = Handle.TrimStartAndEnd().ToLower();
	Name.RemoveFromStart(TEXT("@"));
	if (!Name.EndsWith(TEXT(".oen"))) { Name += TEXT(".oen"); }
	Send(TEXT("GET"), TEXT("/v1/names/resolve?name=") + FGenericPlatformHttp::UrlEncode(Name), FString(), false, [OnResolved](const FOenAnswer& Answer, const TSharedPtr<FJsonObject>& Object)
	{
		bool bRegistered = false;
		FString DisplayName;
		if (Object.IsValid())
		{
			Object->TryGetBoolField(TEXT("registered"), bRegistered);
			Object->TryGetStringField(TEXT("display_name"), DisplayName);
		}
		OnResolved.ExecuteIfBound(bRegistered, DisplayName, Answer);
	});
}

void UOenBlueprintLibrary::SignMatchRecord(const FString& MatchRecord, const FString& PreviousReceiptHash, FOenMatchSigned OnSigned)
{
	FString Body = TEXT("{\"payload_sha256\":\"") + OenSha256(MatchRecord) + TEXT("\"");
	if (!PreviousReceiptHash.IsEmpty()) { Body += TEXT(",\"prev_receipt_hash\":") + JsonString(PreviousReceiptHash); }
	Send(TEXT("POST"), TEXT("/v1/provenance/commit"), Body + TEXT("}"), true, [OnSigned](const FOenAnswer& Answer, const TSharedPtr<FJsonObject>& Object)
	{
		FString Receipt;
		const bool bSigned = Object.IsValid() && Object->TryGetStringField(TEXT("signed_receipt"), Receipt) && !Receipt.IsEmpty();
		OnSigned.ExecuteIfBound(bSigned, Receipt, Answer);
	});
}

void UOenBlueprintLibrary::VerifyMatchReceipt(const FString& Receipt, const FString& MatchRecord, FOenReceiptVerified OnVerified)
{
	const FString Expected = MatchRecord.IsEmpty() ? FString() : OenSha256(MatchRecord);
	Send(TEXT("POST"), TEXT("/v1/execution/verify"), TEXT("{\"receipt\":") + JsonString(Receipt.TrimStartAndEnd()) + TEXT("}"), false, [OnVerified, Expected](const FOenAnswer& Answer, const TSharedPtr<FJsonObject>& Object)
	{
		bool bValid = false;
		if (Object.IsValid()) { Object->TryGetBoolField(TEXT("valid"), bValid); }
		if (bValid && !Expected.IsEmpty())
		{
			const TSharedPtr<FJsonObject>* Claims = nullptr;
			FString Signed;
			bValid = Object->TryGetObjectField(TEXT("claims"), Claims) && (*Claims)->TryGetStringField(TEXT("payload_sha256"), Signed) && Signed == Expected;
		}
		OnVerified.ExecuteIfBound(bValid, Answer);
	});
}

void UOenBlueprintLibrary::MeterOenCall(const FString& Path, const FString& JsonBody, FOenCallMetered OnMetered)
{
	Send(TEXT("POST"), Path, JsonBody.IsEmpty() ? FString(TEXT("{}")) : JsonBody, true, [OnMetered](const FOenAnswer& Answer, const TSharedPtr<FJsonObject>&)
	{
		OnMetered.ExecuteIfBound(Answer.Status == 200, Answer);
	});
}
