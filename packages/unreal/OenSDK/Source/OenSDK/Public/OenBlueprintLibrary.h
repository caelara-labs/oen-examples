#pragma once

#include "CoreMinimal.h"
#include "Kismet/BlueprintFunctionLibrary.h"
#include "OenBlueprintLibrary.generated.h"

/** The answer to one call. Status is 0 when nothing answered, and 402 when the free calls are used or the key is empty (nothing was charged). */
USTRUCT(BlueprintType)
struct OENSDK_API FOenAnswer
{
	GENERATED_BODY()

	UPROPERTY(BlueprintReadOnly, Category = "Open Edge Network") int32 Status = 0;
	/** EGU left on the key, or -1 when the answer does not say. */
	UPROPERTY(BlueprintReadOnly, Category = "Open Edge Network") int32 EguRemaining = -1;
	UPROPERTY(BlueprintReadOnly, Category = "Open Edge Network") FString Json;
	UPROPERTY(BlueprintReadOnly, Category = "Open Edge Network") FString Error;
};

DECLARE_DYNAMIC_DELEGATE_ThreeParams(FOenHandleResolved, bool, bRegistered, const FString&, DisplayName, const FOenAnswer&, Answer);
DECLARE_DYNAMIC_DELEGATE_ThreeParams(FOenMatchSigned, bool, bSigned, const FString&, Receipt, const FOenAnswer&, Answer);
DECLARE_DYNAMIC_DELEGATE_TwoParams(FOenReceiptVerified, bool, bValid, const FOenAnswer&, Answer);
DECLARE_DYNAMIC_DELEGATE_TwoParams(FOenCallMetered, bool, bOk, const FOenAnswer&, Answer);

/**
 * Open Edge Network for Blueprints. Only the SHA-256 of a match record is sent, never the record or player data. The plugin
 * never pays by itself.
 */
UCLASS()
class OENSDK_API UOenBlueprintLibrary : public UBlueprintFunctionLibrary
{
	GENERATED_BODY()

public:
	/**
	 * For a dedicated server. When this is not called, the key comes from the OEN_API_KEY environment variable and the builder
	 * ID from [OenSDK] BuilderId in DefaultGame.ini. Never put a key in a build that players download.
	 */
	UFUNCTION(BlueprintCallable, Category = "Open Edge Network")
	static void SetOenKeys(const FString& ApiKey, const FString& BuilderId);

	/** Looks up a .oen handle. Free; no key is sent. */
	UFUNCTION(BlueprintCallable, Category = "Open Edge Network")
	static void ResolveOenHandle(const FString& Handle, FOenHandleResolved OnResolved);

	/** Signs a match record. Keep its exact text next to the receipt. PreviousReceiptHash may be empty; it chains rounds. */
	UFUNCTION(BlueprintCallable, Category = "Open Edge Network", meta = (AdvancedDisplay = "PreviousReceiptHash"))
	static void SignMatchRecord(const FString& MatchRecord, const FString& PreviousReceiptHash, FOenMatchSigned OnSigned);

	/** Checks a receipt. Free; no key is sent. With a match record, the receipt must be for exactly that text. */
	UFUNCTION(BlueprintCallable, Category = "Open Edge Network")
	static void VerifyMatchReceipt(const FString& Receipt, const FString& MatchRecord, FOenReceiptVerified OnVerified);

	/** Any metered POST route, for example /v1/shield/inspect, with a JSON body. */
	UFUNCTION(BlueprintCallable, Category = "Open Edge Network")
	static void MeterOenCall(const FString& Path, const FString& JsonBody, FOenCallMetered OnMetered);

	/** SHA-256 of the text as UTF-8, in lowercase hex. */
	UFUNCTION(BlueprintPure, Category = "Open Edge Network")
	static FString OenSha256(const FString& Text);
};
